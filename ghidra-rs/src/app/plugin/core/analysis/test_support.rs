//! Hand-assembled x86-64 programs for the analyzer tests.
//!
//! The programs use the `x86:LE:64:default` language of the local Ghidra distribution (see
//! [`require_ghidra_distribution`]); a test that cannot find one says so and returns.

use std::sync::Arc;

use crate::app::plugin::core::analysis::auto_analysis_manager::AutoAnalysisManager;
use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::app::services::analyzer::Analyzer;
use crate::app::util::importer::message_log::MessageLog;
use crate::program::database::function::FunctionRecord;
use crate::program::database::program_db::ProgramDB;
use crate::program::disassemble::disassembler::Disassembler;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::lang::{Language, LanguageID};
use crate::program::model::listing::Program;
use crate::program::model::mem::{Memory, MemoryBlock};
use crate::program::model::symbol::{SourceType, SymbolTable};
use crate::program::util::default_language_service::DefaultLanguageService;
use crate::util::task::DummyMonitor;

/// One block of a test program.
pub(crate) struct Block<'a> {
    pub name: &'a str,
    pub start: i64,
    pub bytes: &'a [u8],
    pub execute: bool,
}

/// A program of `blocks`, or `None` (after saying why) when there is no Ghidra distribution.
pub(crate) fn x86_program(test: &str, blocks: &[Block<'_>]) -> Option<ProgramDB> {
    let dist = require_ghidra_distribution(test)?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let language = service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap();
    let program = ProgramDB::new("test".into(), language.clone()).unwrap();
    {
        let memory = program.get_memory();
        let mut memory = memory.write().unwrap();
        for block in blocks {
            let start = Address::new(language.get_default_space(), block.start);
            let handle = memory
                .create_initialized_block(
                    block.name,
                    &start,
                    Some(&mut &block.bytes[..]),
                    block.bytes.len() as i64,
                    None,
                    false,
                )
                .unwrap();
            handle.write().unwrap().set_execute(block.execute);
        }
    }
    Some(program)
}

/// The address at `offset` in the program's default space.
pub(crate) fn at(program: &ProgramDB, offset: i64) -> Address {
    Address::new(program.get_language().get_default_space(), offset)
}

/// Every address of the program's memory.
pub(crate) fn all_memory(program: &ProgramDB) -> AddressSet {
    let memory = Program::get_memory(program).expect("memory");
    let mut set = AddressSet::new();
    for handle in memory.get_block_handles() {
        let block = handle.read().unwrap();
        set.add_range(&block.get_start(), &block.get_end());
    }
    set
}

/// Disassembles from `offset`, following flow.
pub(crate) fn disassemble(program: &ProgramDB, offset: i64) {
    let mut disassembler = Disassembler::get_program_disassembler(program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program(program, &at(program, offset), None, true);
}

/// Creates a label.
pub(crate) fn label(program: &ProgramDB, offset: i64, name: &str) {
    let symbols = program.get_symbol_table();
    symbols.write().unwrap().create_label(&at(program, offset), name, SourceType::Imported).unwrap();
}

/// Marks `offset` an external entry point.
pub(crate) fn external_entry(program: &ProgramDB, offset: i64) {
    let symbols = program.get_symbol_table();
    symbols.write().unwrap().add_external_entry_point(&at(program, offset)).unwrap();
}

/// Runs `analyzer.added` over `set` (the whole memory when `None`), as the manager would.
pub(crate) fn run_added(analyzer: &mut dyn Analyzer, program: &mut ProgramDB, set: Option<&dyn AddressSetView>) -> bool {
    let everything = all_memory(program);
    let set = set.unwrap_or(&everything);
    analyzer.added(program, set, &DummyMonitor, &mut MessageLog::new()).unwrap()
}

/// A copy of the function at `offset`.
pub(crate) fn function(program: &ProgramDB, offset: i64) -> Option<FunctionRecord> {
    program.get_function_store().read().unwrap().function_at(&at(program, offset)).cloned()
}

/// The entry points of the program's functions, in address order.
pub(crate) fn function_entries(program: &ProgramDB) -> Vec<i64> {
    program.get_function_store().read().unwrap().functions().map(|f| f.entry().offset()).collect()
}

/// The offsets of the program's instructions, in address order.
pub(crate) fn instruction_offsets(program: &ProgramDB) -> Vec<i64> {
    let (start, end) = (at(program, 0), at(program, 0xffff));
    program.instruction_summaries(&start, &end).into_iter().map(|u| u.address.offset()).collect()
}

/// Analyzes `program` with `analyzers` to completion.
pub(crate) fn analyze(program: &mut ProgramDB, analyzers: Vec<Box<dyn Analyzer>>) -> AutoAnalysisManager {
    crate::app::plugin::core::analysis::auto_analysis::analyze_program(program, analyzers, &DummyMonitor).unwrap()
}
