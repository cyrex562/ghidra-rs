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
    program_of_language(test, "x86:LE:64:default", blocks)
}

/// A program of `blocks` in the language `language_id` (e.g. `x86:LE:32:default`), or `None`
/// (after saying why) when there is no Ghidra distribution.
pub(crate) fn program_of_language(test: &str, language_id: &str, blocks: &[Block<'_>]) -> Option<ProgramDB> {
    program_of_language_with_image_base(test, language_id, 0, blocks)
}

/// [`program_of_language`] with the image base set to `image_base` before the blocks are created.
pub(crate) fn program_of_language_with_image_base(
    test: &str,
    language_id: &str,
    image_base: i64,
    blocks: &[Block<'_>],
) -> Option<ProgramDB> {
    let dist = require_ghidra_distribution(test)?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let language = service.get_sleigh_language(&LanguageID::new(language_id).unwrap()).unwrap();
    let program = ProgramDB::new("test".into(), language.clone()).unwrap();
    if image_base != 0 {
        program.set_image_base(Address::new(language.get_default_space(), image_base), false).unwrap();
    }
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

/// A monitor that has already been cancelled: everything but cancellation is [`DummyMonitor`]'s.
pub(crate) struct CancelledMonitor;

impl crate::util::task::TaskMonitor for CancelledMonitor {
    fn is_cancelled(&self) -> bool {
        true
    }
    fn set_show_progress_value(&self, _show: bool) {}
    fn set_message(&self, _message: &str) {}
    fn get_message(&self) -> String {
        String::new()
    }
    fn set_progress(&self, _value: i64) {}
    fn initialize(&self, _max: i64) {}
    fn set_maximum(&self, _max: i64) {}
    fn get_maximum(&self) -> i64 {
        0
    }
    fn set_indeterminate(&self, _indeterminate: bool) {}
    fn is_indeterminate(&self) -> bool {
        false
    }
    fn check_cancelled(&self) -> Result<(), crate::util::exception::CancelledException> {
        Err(crate::util::exception::CancelledException::default())
    }
    fn increment_progress(&self, _amount: i64) {}
    fn get_progress(&self) -> i64 {
        -1
    }
    fn cancel(&self) {}
    fn add_cancelled_listener(&self, _listener: Box<dyn crate::util::task::CancelledListener>) {}
    fn remove_cancelled_listener(&self, _listener: &dyn crate::util::task::CancelledListener) {}
    fn set_cancel_enabled(&self, _enabled: bool) {}
    fn is_cancel_enabled(&self) -> bool {
        true
    }
    fn clear_cancelled(&self) {}
}

/// A little-endian `.eh_frame` CIE with augmentation "zR" (the one gcc emits for x86-64): length
/// 0x14, id 0, version 1, "zR", code align 1, data align -8, return column 16, augmentation
/// length 1, FDE encoding 0x1b (`DW_EH_PE_pcrel | DW_EH_PE_sdata4`), and `DW_CFA_def_cfa r7 8;
/// DW_CFA_offset r16 1; DW_CFA_nop*2`.
pub(crate) const ZR_CIE: [u8; 24] = [
    0x14, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 0x10, 1, 0x1b, 0x0c, 0x07, 0x08, 0x90, 0x01, 0, 0,
];

/// The jump table of [`switch_program`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SwitchTable {
    /// `jmp [rdi*8+0x2000]` through four 8-byte pointers.
    Pointers,
    /// `mov eax,[rdi*4+0x2000]; jmp rax` through four 4-byte pointers.
    Dwords,
}

/// A function at 0x1000 that switches over `edi` (0..=3, else the default at 0x1040) through a
/// table at 0x2000 to the cases 0x1010, 0x1018, 0x1020 and 0x1028, each `mov eax,n; ret`. The
/// code is disassembled from 0x1000, so the cases are not: nothing references them but the table.
/// The computed jump is at 0x1007 ([`SwitchTable::Pointers`]) or 0x100e ([`SwitchTable::Dwords`]).
pub(crate) fn switch_program(test: &str, table: SwitchTable) -> Option<ProgramDB> {
    let mut code = vec![0xccu8; 0x100];
    let mut put = |offset: usize, bytes: &[u8]| code[offset..offset + bytes.len()].copy_from_slice(bytes);
    put(0x00, &[0x83, 0xff, 0x03]); // cmp edi,3
    put(0x03, &[0x77, 0x3b]); // ja 0x1040
    put(0x05, &[0x89, 0xff]); // mov edi,edi
    match table {
        SwitchTable::Pointers => put(0x07, &[0xff, 0x24, 0xfd, 0x00, 0x20, 0x00, 0x00]), // jmp [rdi*8+0x2000]
        SwitchTable::Dwords => {
            put(0x07, &[0x8b, 0x04, 0xbd, 0x00, 0x20, 0x00, 0x00]); // mov eax,[rdi*4+0x2000]
            put(0x0e, &[0xff, 0xe0]); // jmp rax
        }
    }
    for (case, value) in [0x10usize, 0x18, 0x20, 0x28].into_iter().zip([10u8, 20, 30, 40]) {
        put(case, &[0xb8, value, 0, 0, 0, 0xc3]); // mov eax,value; ret
    }
    put(0x40, &[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3]); // mov eax,-1; ret (the default)

    let entries = [0x1010u64, 0x1018, 0x1020, 0x1028];
    let data: Vec<u8> = match table {
        SwitchTable::Pointers => entries.iter().flat_map(|e| e.to_le_bytes()).collect(),
        SwitchTable::Dwords => entries.iter().flat_map(|e| (*e as u32).to_le_bytes()).collect(),
    };
    let program = x86_program(
        test,
        &[
            Block { name: ".text", start: 0x1000, bytes: &code, execute: true },
            Block { name: ".rodata", start: 0x2000, bytes: &data, execute: false },
        ],
    )?;
    disassemble(&program, 0x1000);
    Some(program)
}

/// Creates the function at `offset` (body found by following flow), as `CreateFunctionCmd` does.
pub(crate) fn create_function(program: &ProgramDB, offset: i64) {
    let mut cmd = crate::app::cmd::function::create_function_cmd::CreateFunctionCmd::for_entry(at(program, offset));
    assert!(cmd.apply(program, &DummyMonitor));
}
