use super::*;
use crate::app::cmd::data::exception_handling::eh_tests::{eh_program, ACTION, CATCH, FUNC_INFO, HANDLER_MAP, TRY_BLOCK_MAP, UNWIND_MAP};
use crate::app::plugin::core::analysis::test_support::{at, program_of_language, run_added, Block};
use crate::program::model::lang::CompilerSpecID;
use crate::program::model::mem::memory::Memory;

fn type_name(program: &ProgramDB, offset: i64) -> Option<String> {
    program.defined_data_at(&at(program, offset)).map(|d| d.data_type().get_name().to_string())
}

#[test]
fn the_analyzer_is_named_and_defaults_as_java() {
    let analyzer = PeExceptionAnalyzer::new();
    assert_eq!(analyzer.base().get_name(), "Windows x86 PE Exception Handling");
    assert_eq!(analyzer.base().get_priority().priority(), AnalysisPriority::format_analysis().after().after().priority());
    assert!(analyzer.base().default_enablement());
}

#[test]
fn the_magic_number_pattern_matches_the_three_versions_in_either_byte_order() {
    for first in [0x20u8, 0x21, 0x22] {
        for last in [0x19u8, 0x39, 0x59, 0x79, 0x99, 0xb9, 0xd9, 0xf9] {
            assert!(PeExceptionAnalyzer::matches_magic(&[first, 0x05, 0x93, last], false));
            assert!(PeExceptionAnalyzer::matches_magic(&[last, 0x93, 0x05, first], true));
        }
    }
    assert!(!PeExceptionAnalyzer::matches_magic(&[0x23, 0x05, 0x93, 0x19], false));
    assert!(!PeExceptionAnalyzer::matches_magic(&[0x20, 0x05, 0x93, 0x1a], false));
    assert!(!PeExceptionAnalyzer::matches_magic(&[0x20, 0x05, 0x93, 0x19], true));
}

#[test]
fn it_analyzes_visual_studio_pes_only() {
    let Some(program) = eh_program("it_analyzes_visual_studio_pes_only") else { return };
    let analyzer = PeExceptionAnalyzer::new();
    assert!(analyzer.can_analyze(&program));
    program.set_compiler("gcc:unknown");
    assert!(!analyzer.can_analyze(&program));
}

#[test]
fn it_creates_the_exception_handling_data_it_finds() {
    let Some(mut program) = eh_program("it_creates_the_exception_handling_data_it_finds") else { return };
    let mut analyzer = PeExceptionAnalyzer::new();
    assert!(run_added(&mut analyzer, &mut program, None));
    assert_eq!(type_name(&program, FUNC_INFO).as_deref(), Some("FuncInfo"));
    assert_eq!(type_name(&program, UNWIND_MAP).as_deref(), Some("UnwindMapEntry[2]"));
    assert_eq!(type_name(&program, TRY_BLOCK_MAP).as_deref(), Some("TryBlockMapEntry"));
    assert_eq!(type_name(&program, HANDLER_MAP).as_deref(), Some("HandlerType"));
    assert_eq!(program.function_name_at(&at(&program, ACTION)).as_deref(), Some("Unwind@00401000"));
    assert_eq!(program.function_name_at(&at(&program, CATCH)).as_deref(), Some("Catch_All@00401010"));
}

#[test]
fn it_looks_in_text_when_there_is_no_rdata() {
    // the same data in a block that is not `.rdata`: only `.text` is searched then
    let mut bytes = vec![0u8; 0x40];
    bytes[..4].copy_from_slice(&0x19930520u32.to_le_bytes());
    // a magic number whose maps are not there is not a FuncInfo
    let Some(mut program) = program_of_language(
        "it_looks_in_text_when_there_is_no_rdata",
        "x86:LE:32:default",
        &[Block { name: ".text", start: 0x40_1000, bytes: &bytes, execute: true }],
    ) else {
        return;
    };
    program.set_executable_format(crate::app::util::opinion::pe_loader::PE_NAME);
    program.set_compiler("visualstudio:unknown");
    program.set_compiler_spec_id(CompilerSpecID::new(Some("windows")));
    let mut analyzer = PeExceptionAnalyzer::new();
    assert!(run_added(&mut analyzer, &mut program, None));
    assert_eq!(type_name(&program, 0x40_1000), None);
}

#[test]
fn an_unaligned_or_invalid_magic_number_creates_nothing() {
    let Some(mut program) = eh_program("an_unaligned_or_invalid_magic_number_creates_nothing") else { return };
    // break the FuncInfo's counts: no map has an entry
    let memory = program.get_memory();
    let zeros = [0u8; 4];
    for offset in [4i64, 12] {
        memory.write().unwrap().set_bytes(&at(&program, FUNC_INFO + offset), &zeros).unwrap();
    }
    let mut analyzer = PeExceptionAnalyzer::new();
    assert!(run_added(&mut analyzer, &mut program, None));
    assert_eq!(type_name(&program, FUNC_INFO), None);
}
