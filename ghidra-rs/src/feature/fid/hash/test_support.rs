//! Test fixtures for the Function ID hasher: a [`ProgramDB`] over the toy sleigh language
//! (`decode_tests`) with real instructions disassembled into its own listing, and functions over
//! them. Not a port of any Java class.

use std::sync::Arc;

use crate::app::plugin::processors::sleigh::sleigh_instruction_prototype::decode_tests;
use crate::program::database::function::function_store::FunctionRecord;
use crate::program::database::mem::MemoryMapDB;
use crate::program::database::program_db::ProgramDB;
use crate::program::disassemble::Disassembler;
use crate::program::model::address::{Address, AddressSet, AddressSpace};
use crate::program::model::lang::language::Language;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::symbol::SourceType;
use crate::util::task::DummyMonitor;

/// The address `offset` of the toy language's default space.
pub(crate) fn toy_address(program: &ProgramDB, offset: i64) -> Address {
    let space: Arc<AddressSpace> = program.get_language().get_default_space();
    Address::new(space, offset)
}

/// A program holding `code` at `0x1000`, disassembled by following flow from `0x1000`.
pub(crate) fn toy_program(code: &[u8]) -> Arc<ProgramDB> {
    toy_program_from(code, &[0x1000])
}

/// A program holding `code` at `0x1000`, disassembled by following flow from each of `starts`.
pub(crate) fn toy_program_from(code: &[u8], starts: &[i64]) -> Arc<ProgramDB> {
    let language = decode_tests::language();
    let program = ProgramDB::new("toy".into(), language.clone()).unwrap();
    let start = toy_address(&program, 0x1000);
    program
        .get_memory()
        .write()
        .unwrap()
        .create_initialized_block("code", &start, Some(&mut &code[..]), code.len() as i64, None, false)
        .unwrap();
    let factory = SleighLanguage::get_address_factory(&language);
    let mut disassembler = Disassembler::get_disassembler(language, factory, Arc::new(DummyMonitor), None);
    {
        let listing = program.get_listing_store();
        let mut listing = listing.write().unwrap();
        let memory = MemoryMapDB::as_memory(&program.get_memory());
        for offset in starts {
            let start = toy_address(&program, *offset);
            disassembler.disassemble_into(&mut listing, None, memory.clone(), &start, None, None, true);
        }
    }
    Arc::new(program)
}

/// A function named `f` entered at `entry` whose body is the inclusive `ranges`.
pub(crate) fn function_with_body(program: &Arc<ProgramDB>, entry: i64, ranges: &[(i64, i64)]) -> FunctionRecord {
    let mut body = AddressSet::new();
    for (min, max) in ranges {
        body.add_range(&toy_address(program, *min), &toy_address(program, *max));
    }
    let entry = toy_address(program, entry);
    let id = program.create_function("f", &entry, &body, SourceType::Analysis).unwrap();
    let functions = program.get_function_store();
    let functions = functions.read().unwrap();
    functions.function(id).unwrap().clone()
}
