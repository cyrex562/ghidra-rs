use super::*;
use crate::app::plugin::core::analysis::test_support::{
    analyze, create_function, disassemble, function, program_of_language, x86_program, Block,
};
use crate::app::services::analyzer::Analyzer;

#[test]
fn it_is_the_x86_function_callee_purge_function_analyzer() {
    let analyzer = X86FunctionPurgeAnalyzer::new();
    let analyzer: &dyn Analyzer = &analyzer;
    assert_eq!(analyzer.get_name(), "X86 Function Callee Purge");
    assert_eq!(analyzer.get_analysis_type(), AnalyzerType::FunctionAnalyzer);
    assert_eq!(analyzer.get_priority().priority(), AnalysisPriority::function_analysis().priority());
    assert!(!analyzer.supports_one_time_analysis());
}

#[test]
fn it_analyzes_32_bit_x86_programs_only() {
    let code = [0xc2u8, 0x08, 0x00, 0xcc];
    let block = [Block { name: ".text", start: 0x1000, bytes: &code, execute: true }];
    let Some(program32) = program_of_language("it_analyzes_32_bit_x86_programs_only", "x86:LE:32:default", &block) else {
        return;
    };
    let program64 = x86_program("it_analyzes_32_bit_x86_programs_only", &block).unwrap();
    let analyzer = X86FunctionPurgeAnalyzer::new();
    let analyzer: &dyn Analyzer = &analyzer;
    assert!(analyzer.get_default_enablement(&program32));
    assert!(analyzer.can_analyze(&program32));
    assert!(!analyzer.can_analyze(&program64));
}

#[test]
fn running_it_in_a_manager_sets_the_purge_of_each_function() {
    let mut code = vec![0xccu8; 0x20];
    code[0x00..0x03].copy_from_slice(&[0xc2, 0x08, 0x00]);
    let Some(mut program) = program_of_language(
        "running_it_in_a_manager_sets_the_purge_of_each_function",
        "x86:LE:32:default",
        &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    create_function(&program, 0x1000);

    let manager = analyze(&mut program, vec![Box::new(X86FunctionPurgeAnalyzer::new())]);

    assert_eq!(manager.get_timed_tasks(), ["X86 Function Callee Purge"]);
    let id = function(&program, 0x1000).unwrap().id();
    assert_eq!(program.get_function_store().read().unwrap().stack_purge_size(id), Some(8));
}
