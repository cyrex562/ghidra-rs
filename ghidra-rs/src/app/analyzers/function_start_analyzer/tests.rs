//! `FunctionStartAnalyzer` and its subclasses over hand-assembled x86-64 programs (the Ghidra
//! distribution's language; the tests pass vacuously, with a message, when it is absent). The
//! patterns are small `<patternlist>`s read through the analyzer's own factory, so the real
//! `funcstart`, `possiblefuncstart` and `codeboundary` actions run over real bytes.

use super::*;
use crate::app::analyzers::{
    FunctionStartDataPostAnalyzer, FunctionStartFuncAnalyzer, FunctionStartPostAnalyzer, FunctionStartPreFuncAnalyzer,
};
use crate::app::plugin::core::analysis::auto_analysis::default_analyzers;
use crate::app::plugin::core::analysis::test_support::{
    analyze, at, disassemble, external_entry, function, function_entries, instruction_offsets, run_added, x86_program,
    Block,
};
use crate::app::services::analyzer::Analyzer;
use crate::program::model::lang::CompilerSpecID;
use std::any::Any;
use std::cell::RefCell;
use std::collections::HashMap;

/// `push rbp; mov rbp, rsp; pop rbp; ret`.
const FUNCTION: [u8; 6] = [0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3];

/// A one block program: `0xcc` fill with `bytes` placed at their offsets from 0x1000.
fn program(test: &str, bytes: &[(usize, &[u8])]) -> Option<ProgramDB> {
    let mut code = vec![0xccu8; 0x200];
    for (offset, data) in bytes {
        code[*offset..*offset + data.len()].copy_from_slice(data);
    }
    x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }])
}

/// A pattern of `bytes` with `action` (an XML element) attached.
fn pattern(bytes: &str, action: &str) -> String {
    format!("<pattern><data>{bytes}</data>{action}</pattern>")
}

/// A pattern file of `patterns`.
fn pattern_list(patterns: &[String]) -> String {
    format!("<patternlist>{}</patternlist>", patterns.concat())
}

/// Makes `analyzer` search for the patterns of `xml`, built by its own factory.
fn use_patterns(analyzer: &mut FunctionStartAnalyzer, xml: &str) {
    let mut patterns = Vec::new();
    Pattern::read_patterns(xml, "test", &mut patterns, &analyzer.pattern_factory()).expect("patterns read");
    analyzer.set_explicit_state(BulkPatternSearcher::new(patterns));
}

/// A function start analyzer searching for one `bytes` pattern with `action`.
fn analyzer_for(bytes: &str, action: &str) -> FunctionStartAnalyzer {
    let mut analyzer = FunctionStartAnalyzer::new();
    use_patterns(&mut analyzer, &pattern_list(&[pattern(bytes, action)]));
    analyzer
}

/// Runs what the manager would have queued from the analyzer: every requested analysis, soonest
/// priority first, until none is left.
fn run_deferred(program: &ProgramDB) {
    loop {
        let mut requests = program.take_deferred_analyses();
        if requests.is_empty() {
            return;
        }
        requests.sort_by_key(|r| r.priority);
        for request in requests {
            (request.run)(program, &request.set, &DummyMonitor);
        }
    }
}

/// Creates a function at `offset`.
fn create_function(program: &ProgramDB, offset: i64) {
    assert!(CreateFunctionCmd::for_entry(at(program, offset)).apply(program, &DummyMonitor));
}

/// The names of the symbols at `offset`.
fn symbol_names(program: &ProgramDB, offset: i64) -> Vec<String> {
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap();
    symbols.get_symbols(&at(program, offset)).unwrap().iter().map(|s| s.get_name().to_string()).collect()
}

#[test]
fn funcstart_disassembles_and_creates_a_function_at_a_match_in_undefined_bytes() {
    let Some(mut program) = program(
        "funcstart_disassembles_and_creates_a_function_at_a_match_in_undefined_bytes",
        &[(0x10, &FUNCTION)],
    ) else {
        return;
    };
    let mut analyzer = analyzer_for("0x554889e5", "<funcstart/>");

    assert!(run_added(&mut analyzer, &mut program, None));
    // the code is disassembled at once, the function is left to the manager
    assert_eq!(instruction_offsets(&program), vec![0x1010, 0x1011, 0x1014, 0x1015]);
    assert!(function_entries(&program).is_empty());
    let requests = program.take_deferred_analyses();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].name, "Create Function");
    // one before the disassembly priority, which is two before the analyzer's
    assert_eq!(requests[0].priority, AnalysisPriority::code_analysis().after().after().priority() - 1);
    for request in requests {
        assert!((request.run)(&program, &request.set, &DummyMonitor));
    }
    assert_eq!(function_entries(&program), vec![0x1010]);
}

#[test]
fn the_after_defined_constraint_requires_something_defined_right_before_the_match() {
    let Some(mut program) = program(
        "the_after_defined_constraint_requires_something_defined_right_before_the_match",
        &[(0x00, &[0xc3]), (0x01, &FUNCTION), (0x10, &FUNCTION)],
    ) else {
        return;
    };
    disassemble(&program, 0x1000); // the ret
    let mut analyzer = analyzer_for("0x554889e5", r#"<funcstart after="defined"/>"#);

    run_added(&mut analyzer, &mut program, None);
    run_deferred(&program);

    // 0x1001 follows the defined ret; 0x1010 follows undefined bytes
    assert_eq!(function_entries(&program), vec![0x1001]);
    assert_eq!(instruction_offsets(&program), vec![0x1000, 0x1001, 0x1002, 0x1005, 0x1006]);
    assert!(analyzer.has_code_constraints() && analyzer.has_data_constraints());
    assert!(!analyzer.has_function_start_constraints());
}

/// `checkAfterName` for `after="ptr"` (and `defined`, past an undefined byte) counts an external entry point as a
/// reference to the address, a pure data one (`RefType.EXTERNAL_REF`): a match at an entry point passes.
#[test]
fn an_external_entry_point_is_a_pure_data_reference_for_the_after_constraint() {
    let test = "an_external_entry_point_is_a_pure_data_reference_for_the_after_constraint";
    let Some(mut program) = program(test, &[(0x10, &FUNCTION), (0x30, &FUNCTION)]) else { return };
    program.get_symbol_table().write().unwrap().add_external_entry_point(&at(&program, 0x1010)).unwrap();
    let mut analyzer = analyzer_for("0x554889e5", r#"<funcstart after="defined"/>"#);

    run_added(&mut analyzer, &mut program, None);
    run_deferred(&program);

    // 0x1010 follows undefined bytes but is an entry point; 0x1030 is referenced by nothing
    assert_eq!(function_entries(&program), vec![0x1010]);
}

#[test]
fn the_after_function_constraint_requires_a_function_ending_right_before_the_match() {
    // F1 at 0x1000 is a function; the next function's bytes follow it at once, and a third copy
    // follows undefined bytes
    let Some(mut program) = program(
        "the_after_function_constraint_requires_a_function_ending_right_before_the_match",
        &[(0x00, &FUNCTION), (0x06, &FUNCTION), (0x20, &FUNCTION)],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    create_function(&program, 0x1000);
    let mut analyzer = analyzer_for("0x554889e5", r#"<funcstart after="function"/>"#);

    run_added(&mut analyzer, &mut program, None);
    run_deferred(&program);

    // 0x1000 is in a function already; 0x1006 follows F1, which does not contain it; 0x1020 has
    // no function above it
    assert_eq!(function_entries(&program), vec![0x1000, 0x1006]);
    assert!(analyzer.has_code_constraints() && !analyzer.has_data_constraints());
}

#[test]
fn validcode_requires_the_instructions_to_decode() {
    let Some(mut program) = program(
        "validcode_requires_the_instructions_to_decode",
        &[(0x10, &FUNCTION), (0x30, &[0x55, 0x48, 0x89, 0xe5, 0x06, 0x06])],
    ) else {
        return;
    };
    let mut analyzer = analyzer_for("0x554889e5", r#"<funcstart validcode="3"/>"#);

    run_added(&mut analyzer, &mut program, None);
    run_deferred(&program);

    // push/mov then bytes that are not an instruction in 64-bit mode: only two valid instructions
    assert_eq!(function_entries(&program), vec![0x1010]);
}

#[test]
fn a_match_inside_an_existing_function_creates_nothing() {
    let Some(mut program) = program(
        "a_match_inside_an_existing_function_creates_nothing",
        &[(0x00, &[0x55, 0x48, 0x89, 0xe5, 0x55, 0x48, 0x89, 0xe5, 0x5d, 0x5d, 0xc3])],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    create_function(&program, 0x1000);
    let mut analyzer = analyzer_for("0x554889e5", "<funcstart/>");

    run_added(&mut analyzer, &mut program, None);

    // the matches at 0x1000 and 0x1004 are instructions of a function: nothing to schedule
    assert!(program.take_deferred_analyses().is_empty());
    assert_eq!(function_entries(&program), vec![0x1000]);
    assert_eq!(function(&program, 0x1000).unwrap().body().num_addresses(), 11);
}

#[test]
fn codeboundary_disassembles_undefined_bytes_and_protects_the_location_without_a_function() {
    let Some(mut program) = program(
        "codeboundary_disassembles_undefined_bytes_and_protects_the_location_without_a_function",
        &[(0x10, &[0x90, 0x90, 0xc3])],
    ) else {
        return;
    };
    let mut analyzer = analyzer_for("0x9090c3", "<codeboundary/>");

    run_added(&mut analyzer, &mut program, None);

    assert_eq!(instruction_offsets(&program), vec![0x1010, 0x1011, 0x1012]);
    assert!(program.take_deferred_analyses().is_empty());
    assert!(function_entries(&program).is_empty());
    assert!(program.analysis_protected_locations().contains(&at(&program, 0x1010)));
}

#[test]
fn setcontext_is_applied_to_the_program_context_and_disassembly_honours_it() {
    // `mov eax, imm32` is a 16 bit `mov ax, 1` followed by a `ret` once `opsize` is 0
    let Some(mut program) = program(
        "setcontext_is_applied_to_the_program_context_and_disassembly_honours_it",
        &[(0x10, &[0xb8, 0x01, 0x00, 0xc3])],
    ) else {
        return;
    };
    let mut analyzer = analyzer_for("0xb8", r#"<setcontext name="opsize" value="0"/><codeboundary/>"#);

    run_added(&mut analyzer, &mut program, None);

    let opsize = program.get_language().get_register_by_name("opsize").unwrap();
    {
        let context = program.get_program_context().expect("a program context");
        assert_eq!(context.get_value(&opsize, &at(&program, 0x1010), false), Some(0));
        assert!(context.get_non_default_value(&opsize, &at(&program, 0x1010)).is_some());
        // the value was set at the match only: a default elsewhere
        assert_eq!(context.get_value(&opsize, &at(&program, 0x1020), false), Some(1));
    }
    assert_eq!(instruction_offsets(&program), vec![0x1010, 0x1013]);
}

#[test]
fn possiblefuncstart_disassembles_now_and_creates_the_function_later() {
    let Some(mut program) = program(
        "possiblefuncstart_disassembles_now_and_creates_the_function_later",
        &[(0x10, &FUNCTION)],
    ) else {
        return;
    };
    let mut analyzer = analyzer_for("0x554889e5", "<possiblefuncstart/>");

    run_added(&mut analyzer, &mut program, None);

    assert_eq!(instruction_offsets(&program), vec![0x1010, 0x1011, 0x1014, 0x1015]);
    let requests = program.take_deferred_analyses();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].name, "Function Start Search delayed");
    assert_eq!(requests[0].priority, AnalysisPriority::data_analysis().after().priority());
    assert!(function_entries(&program).is_empty());
    for request in requests {
        (request.run)(&program, &request.set, &DummyMonitor);
    }
    assert_eq!(function_entries(&program), vec![0x1010]);
}

#[test]
fn the_delayed_creator_skips_conditional_targets_and_overlaps() {
    // 0x1000: jz 0x1020; ret       0x1020: ret (a conditional target)
    // 0x1040: ret                  0x1050: nop; ret (a function; 0x1051 is inside it)
    let Some(program) = program(
        "the_delayed_creator_skips_conditional_targets_and_overlaps",
        &[(0x00, &[0x74, 0x1e, 0xc3]), (0x20, &[0xc3]), (0x40, &[0xc3]), (0x50, &[0x90, 0xc3])],
    ) else {
        return;
    };
    for offset in [0x1000, 0x1040, 0x1050] {
        disassemble(&program, offset);
    }
    create_function(&program, 0x1050);
    let mut set = AddressSet::new();
    for offset in [0x1020, 0x1040, 0x1050, 0x1051] {
        set.add_address(&at(&program, offset));
    }

    assert!(possible_delayed_function_creator(&program, &set, &DummyMonitor));

    // 0x1020 is the target of a conditional jump; 0x1050 is already a function's entry
    assert_eq!(function_entries(&program), vec![0x1040, 0x1050]);
    let bookmarks = program.get_bookmark_store();
    let bookmarks = bookmarks.read().unwrap();
    let overlap = bookmarks
        .get_bookmark(&at(&program, 0x1051), bookmark_type::ANALYSIS, "Function Start Search delayed Overlap")
        .expect("overlap bookmark");
    assert_eq!(overlap.comment(), "Function exists at probable good function start");
    assert_eq!(bookmarks.get_bookmark_count(), 1);
}

#[test]
fn label_names_a_function_once_and_thunk_leaves_a_function_that_already_thunks_alone() {
    // 0x1000: jmp 0x1100        0x1100: ret
    let Some(mut program) = program(
        "label_names_a_function_once_and_thunk_leaves_a_function_that_already_thunks_alone",
        &[(0x00, &[0xe9, 0xfb, 0x00, 0x00, 0x00]), (0x100, &[0xc3])],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    disassemble(&program, 0x1100);
    // the jump's target first: a function there keeps the jump out of the first one's body, and
    // makes the function at the jump a thunk of it when it is created
    create_function(&program, 0x1100);
    create_function(&program, 0x1000);
    assert!(function(&program, 0x1000).unwrap().is_thunk());
    let thunk_target = function(&program, 0x1000).unwrap().thunk_target();
    let mut analyzer = analyzer_for("0xe9", r#"<funcstart thunk="true" label="thunky"/>"#);

    run_added(&mut analyzer, &mut program, None);

    // `thunk` does not make a thunk of a function that is one
    assert_eq!(function(&program, 0x1000).unwrap().thunk_target(), thunk_target);
    assert!(symbol_names(&program, 0x1000).iter().any(|n| n == "thunky"), "{:?}", symbol_names(&program, 0x1000));
    let count = symbol_names(&program, 0x1000).len();
    run_added(&mut analyzer, &mut program, None);
    assert_eq!(symbol_names(&program, 0x1000).len(), count, "a name already there is not made again");
}

#[test]
fn noreturn_marks_the_function_at_the_match() {
    let Some(mut program) = program("noreturn_marks_the_function_at_the_match", &[(0x00, &[0xc3])]) else {
        return;
    };
    disassemble(&program, 0x1000);
    create_function(&program, 0x1000);
    assert!(!function(&program, 0x1000).unwrap().is_no_return());
    let mut analyzer = analyzer_for("0xc3", r#"<funcstart noreturn="true"/>"#);

    run_added(&mut analyzer, &mut program, None);

    assert!(function(&program, 0x1000).unwrap().is_no_return());
}

#[test]
fn the_section_attribute_restricts_a_pattern_to_blocks_of_that_name() {
    let Some(mut program) = x86_program(
        "the_section_attribute_restricts_a_pattern_to_blocks_of_that_name",
        &[
            Block { name: ".text", start: 0x1000, bytes: &FUNCTION, execute: true },
            Block { name: ".PLT", start: 0x2000, bytes: &FUNCTION, execute: true },
            Block { name: ".plt.got", start: 0x3000, bytes: &FUNCTION, execute: true },
        ],
    ) else {
        return;
    };
    let mut analyzer = analyzer_for("0x554889e5", r#"<funcstart section="(?i)(\.plt)"/>"#);

    run_added(&mut analyzer, &mut program, None);
    run_deferred(&program);

    // the whole name must match: ".plt.got" does not
    assert_eq!(function_entries(&program), vec![0x2000]);
}

#[test]
fn the_funcstart_attributes_set_what_kind_of_analyzer_is_needed() {
    let Some(program) = program("the_funcstart_attributes_set_what_kind_of_analyzer_is_needed", &[]) else {
        return;
    };
    for (action, code, data, function_start) in [
        (r#"<funcstart after="function"/>"#, true, false, false),
        (r#"<funcstart after="instruction"/>"#, true, false, false),
        (r#"<funcstart after="data"/>"#, false, true, false),
        (r#"<funcstart after="ptr"/>"#, false, true, false),
        (r#"<funcstart after="defined"/>"#, true, true, false),
        (r#"<possiblefuncstart after="defined"/>"#, true, true, false),
        (r#"<funcstart validcode="function" label="x"/>"#, false, false, true),
        ("<funcstart/>", false, false, false),
        ("<codeboundary/>", false, false, false),
    ] {
        let analyzer = analyzer_for("0x90", action);
        assert!(analyzer.initialize(&program).is_some());
        assert_eq!(
            (analyzer.has_code_constraints(), analyzer.has_data_constraints(), analyzer.has_function_start_constraints()),
            (code, data, function_start),
            "{action}"
        );
    }
}

#[test]
fn a_bad_validcode_value_fails_the_pattern_file() {
    let analyzer = FunctionStartAnalyzer::new();
    let mut patterns = Vec::new();
    let xml = pattern_list(&[pattern("0x90", r#"<funcstart validcode="lots"/>"#)]);
    let error = Pattern::read_patterns(&xml, "test", &mut patterns, &analyzer.pattern_factory()).unwrap_err();
    assert!(error.message().contains("lots"), "{}", error.message());

    let xml = pattern_list(&[pattern("0x90", r#"<funcstart section="(unclosed"/>"#)]);
    assert!(Pattern::read_patterns(&xml, "test", &mut patterns, &analyzer.pattern_factory()).is_err());
}

#[test]
fn the_factory_supplies_the_four_actions_and_the_align_rule() {
    let factory = FunctionStartAnalyzer::new().pattern_factory();
    for name in ["funcstart", "possiblefuncstart", "codeboundary", "setcontext"] {
        assert!(factory.get_match_action_by_name(name).is_some(), "{name}");
    }
    assert!(factory.get_match_action_by_name("nothing").is_none());
    assert!(factory.get_post_rule_by_name("align").is_some());
    assert!(factory.get_post_rule_by_name("nothing").is_none());
}

#[test]
fn setcontext_reads_its_register_and_value_and_keeps_them() {
    let analyzer = FunctionStartAnalyzer::new();
    let action = analyzer.context_action("addrsize", 2);
    assert_eq!((action.get_name(), action.get_value()), (Some("addrsize"), Some(2)));

    let mut patterns = Vec::new();
    let xml = pattern_list(&[pattern("0x90", r#"<setcontext name="longMode" value="1"/><funcstart/>"#)]);
    Pattern::read_patterns(&xml, "test", &mut patterns, &analyzer.pattern_factory()).unwrap();
    assert_eq!(patterns[0].get_match_actions().len(), 2);
}

#[test]
fn the_analyzers_are_named_typed_and_prioritized_as_in_java() {
    fn describe(a: &dyn Analyzer) -> (String, AnalyzerType, i32, bool, bool) {
        (a.get_name(), a.get_analysis_type(), a.get_priority().priority(), a.supports_one_time_analysis(), a.is_prototype())
    }
    assert_eq!(
        describe(&FunctionStartAnalyzer::new()),
        ("Function Start Search".to_string(), AnalyzerType::ByteAnalyzer, 402, true, false)
    );
    assert_eq!(
        describe(&FunctionStartPreFuncAnalyzer::new()),
        ("Function Start Pre Search".to_string(), AnalyzerType::ByteAnalyzer, 199, true, false)
    );
    assert_eq!(
        describe(&FunctionStartFuncAnalyzer::new()),
        ("Function Start Search".to_string(), AnalyzerType::FunctionAnalyzer, 498, false, false)
    );
    assert_eq!(
        describe(&FunctionStartPostAnalyzer::new()),
        ("Function Start Search After Code".to_string(), AnalyzerType::InstructionAnalyzer, 898, false, false)
    );
    assert_eq!(
        describe(&FunctionStartDataPostAnalyzer::new()),
        ("Function Start Search After Data".to_string(), AnalyzerType::DataAnalyzer, 898, false, false)
    );
    assert_eq!(
        FunctionStartAnalyzer::new().get_description(),
        "Search for architecture specific byte patterns: typically starts of functions"
    );
    assert!(FunctionStartPreFuncAnalyzer::new().get_description().contains("better found before any code is disassembled"));
}

#[test]
fn the_analyzers_apply_to_x86_64_gcc_programs_by_the_constraints_of_their_patterns() {
    let Some(program) = program("the_analyzers_apply_to_x86_64_gcc_programs_by_the_constraints_of_their_patterns", &[])
    else {
        return;
    };
    program.set_compiler_spec_id(CompilerSpecID::new(Some("gcc")));
    assert!(Analyzer::can_analyze(&FunctionStartAnalyzer::new(), &program));
    assert!(Analyzer::can_analyze(&FunctionStartPreFuncAnalyzer::new(), &program));
    assert!(Analyzer::can_analyze(&FunctionStartPostAnalyzer::new(), &program), "its patterns have `after=\"defined\"`");
    assert!(Analyzer::can_analyze(&FunctionStartDataPostAnalyzer::new(), &program));
    assert!(!Analyzer::can_analyze(&FunctionStartFuncAnalyzer::new(), &program), "no 64-bit gcc pattern needs an existing function");

    // no pattern files for a compiler the constraints do not name
    program.set_compiler_spec_id(CompilerSpecID::new(Some("nothing")));
    assert!(!Analyzer::can_analyze(&FunctionStartAnalyzer::new(), &program));
    assert!(!Analyzer::can_analyze(&FunctionStartPostAnalyzer::new(), &program));
}

#[test]
fn a_program_of_another_language_has_no_pattern_files() {
    use crate::app::plugin::processors::sleigh::sleigh_instruction_prototype::decode_tests;
    let program = ProgramDB::new("toy".into(), decode_tests::language()).unwrap();
    assert!(!Analyzer::can_analyze(&FunctionStartAnalyzer::new(), &program));
    assert!(!Analyzer::can_analyze(&FunctionStartPreFuncAnalyzer::new(), &program));
    assert!(!Analyzer::can_analyze(&FunctionStartPostAnalyzer::new(), &program));
    assert!(!Analyzer::can_analyze(&FunctionStartDataPostAnalyzer::new(), &program));
    assert!(!Analyzer::can_analyze(&FunctionStartFuncAnalyzer::new(), &program));
}

#[test]
fn an_analyzer_that_cannot_read_patterns_reports_it_and_does_nothing() {
    use crate::app::plugin::processors::sleigh::sleigh_instruction_prototype::decode_tests;
    let mut program = ProgramDB::new("toy".into(), decode_tests::language()).unwrap();
    let mut analyzer = FunctionStartAnalyzer::new();
    let mut log = MessageLog::new();
    assert!(!Analyzer::added(&mut analyzer, &mut program, &AddressSet::new(), &DummyMonitor, &mut log).unwrap());
    assert!(log.has_messages());
    assert_eq!(log.get_status(), "Could not initialize a search state.");
}

/// Options that remember what is registered and put.
#[derive(Default)]
struct TestOptions {
    values: RefCell<HashMap<String, bool>>,
}

impl Options for TestOptions {
    fn contains(&self, option_name: &str) -> bool {
        self.values.borrow().contains_key(option_name)
    }

    fn is_default_value(&self, _option_name: &str) -> bool {
        true
    }

    fn get_object(&self, option_name: &str, default_value: Box<dyn Any>) -> Box<dyn Any> {
        match self.values.borrow().get(option_name) {
            Some(value) => Box::new(*value),
            None => default_value,
        }
    }

    fn get_boolean(&self, option_name: &str, default_value: bool) -> bool {
        self.values.borrow().get(option_name).copied().unwrap_or(default_value)
    }

    fn put_object(&mut self, option_name: &str, obj: Box<dyn Any>) {
        self.values.borrow_mut().insert(option_name.to_string(), *obj.downcast::<bool>().expect("bool"));
    }

    fn register_option(
        &mut self,
        option_name: &str,
        default_value: Box<dyn Any>,
        _help: Option<Box<dyn crate::framework::seam_stubs::HelpLocation>>,
        _description: &str,
    ) {
        let value = *default_value.downcast::<bool>().expect("bool");
        self.values.borrow_mut().insert(option_name.to_string(), value);
    }
}

/// An analyzer finding the function at 0x1010 and the possible one at 0x1030.
fn bookmarking_analyzer() -> FunctionStartAnalyzer {
    let mut analyzer = FunctionStartAnalyzer::new();
    use_patterns(
        &mut analyzer,
        &pattern_list(&[
            pattern("0x554889e5 0x5d", "<funcstart/>"),
            pattern("0x554889e5 0x90", "<possiblefuncstart/>"),
        ]),
    );
    analyzer
}

const BOOKMARK_SITES: [(usize, &[u8]); 2] = [(0x10, &FUNCTION), (0x30, &[0x55, 0x48, 0x89, 0xe5, 0x90, 0xc3])];

#[test]
fn the_bookmark_option_marks_the_functions_and_possible_functions_the_patterns_find() {
    let test = "the_bookmark_option_marks_the_functions_and_possible_functions_the_patterns_find";
    let Some(mut program) = program(test, &BOOKMARK_SITES) else { return };
    let mut analyzer = bookmarking_analyzer();
    let mut options = TestOptions::default();
    analyzer.register_options_impl(&mut options);
    assert_eq!(options.values.borrow().get(OPTION_NAME_DATABLOCKS), Some(&false));
    assert_eq!(options.values.borrow().get(OPTION_NAME_BOOKMARKS), Some(&false));

    // off by default
    run_added(&mut analyzer, &mut program, None);
    assert_eq!(program.get_bookmark_store().read().unwrap().get_bookmark_count(), 0);

    options.put_object(OPTION_NAME_BOOKMARKS, Box::new(true));
    let mut analyzer = bookmarking_analyzer();
    analyzer.options_changed_impl(&options);
    let Some(mut program) = self::program(test, &BOOKMARK_SITES) else { return };
    run_added(&mut analyzer, &mut program, None);
    let bookmarks = program.get_bookmark_store();
    let bookmarks = bookmarks.read().unwrap();
    let found = bookmarks
        .get_bookmark(&at(&program, 0x1010), bookmark_type::ANALYSIS, "Function Start Search")
        .expect("function bookmark");
    assert_eq!(found.comment(), "Match pattern 0");
    let possible = bookmarks
        .get_bookmark(&at(&program, 0x1030), bookmark_type::ANALYSIS, "Possible Function Start Search")
        .expect("possible bookmark");
    assert_eq!(possible.comment(), "Match pattern 0");
    assert_eq!(bookmarks.get_bookmark_count(), 2);
}

#[test]
fn data_blocks_are_searched_only_when_the_option_says_so() {
    let Some(mut program) = x86_program(
        "data_blocks_are_searched_only_when_the_option_says_so",
        &[
            Block { name: ".text", start: 0x1000, bytes: &[0xcc; 0x10], execute: true },
            Block { name: ".data", start: 0x2000, bytes: &FUNCTION, execute: false },
        ],
    ) else {
        return;
    };
    let mut analyzer = analyzer_for("0x554889e5", "<funcstart/>");
    run_added(&mut analyzer, &mut program, None);
    assert!(program.take_deferred_analyses().is_empty(), "the data block is not executable");

    let mut options = TestOptions::default();
    options.put_object(OPTION_NAME_DATABLOCKS, Box::new(true));
    analyzer.options_changed_impl(&options);
    run_added(&mut analyzer, &mut program, None);
    run_deferred(&program);
    assert_eq!(function_entries(&program), vec![0x2000]);
}

#[test]
fn the_func_analyzer_finishes_matches_that_waited_for_a_function() {
    // 0x1000: mov ebx, [rsp]; ret -- a pattern that may only match at an existing function
    let Some(mut program) = program(
        "the_func_analyzer_finishes_matches_that_waited_for_a_function",
        &[(0x00, &[0x8b, 0x1c, 0x24, 0xc3])],
    ) else {
        return;
    };
    let xml = pattern_list(&[pattern("0x8b1c24c3", r#"<funcstart label="__get_pc" validcode="function"/>"#)]);
    let mut first = FunctionStartAnalyzer::new();
    use_patterns(&mut first, &xml);
    run_added(&mut first, &mut program, None);

    // no function there: the match is noted and nothing else happens
    assert!(first.has_function_start_constraints());
    assert!(FunctionStartAnalyzer::potential_matches(&program).contains(&at(&program, 0x1000)));
    assert!(symbol_names(&program, 0x1000).iter().all(|n| n != "__get_pc"));

    disassemble(&program, 0x1000);
    create_function(&program, 0x1000);
    let mut second = FunctionStartFuncAnalyzer::new();
    {
        let inner = second.function_start_analyzer_mut();
        use_patterns(inner, &xml);
    }
    run_added(&mut second, &mut program, None);
    assert!(symbol_names(&program, 0x1000).iter().any(|n| n == "__get_pc"), "{:?}", symbol_names(&program, 0x1000));

    // a search that does not cover the noted address has nothing to do
    let mut third = FunctionStartFuncAnalyzer::new();
    use_patterns(third.function_start_analyzer_mut(), &xml);
    let mut other = AddressSet::new();
    other.add_address(&at(&program, 0x1100));
    assert!(run_added(&mut third, &mut program, Some(&other as &dyn AddressSetView)));
}

#[test]
fn searching_again_forgets_the_noted_matches_of_the_searched_addresses() {
    let Some(mut program) = program(
        "searching_again_forgets_the_noted_matches_of_the_searched_addresses",
        &[(0x00, &[0x8b, 0x1c, 0x24, 0xc3])],
    ) else {
        return;
    };
    let mut analyzer = analyzer_for("0x8b1c24c3", r#"<funcstart validcode="function"/>"#);
    run_added(&mut analyzer, &mut program, None);
    assert!(!FunctionStartAnalyzer::potential_matches(&program).is_empty());

    // the bytes are no longer a match: the note is cleared by the next search over the address
    let mut other = FunctionStartAnalyzer::new();
    use_patterns(&mut other, &pattern_list(&[pattern("0x00", "<funcstart/>")]));
    run_added(&mut other, &mut program, None);
    assert!(FunctionStartAnalyzer::potential_matches(&program).is_empty());
}

/// The three functions one after another in a gcc program: only the first is reachable from the
/// entry point; the byte patterns find the others.
#[test]
fn the_default_analyzers_find_functions_the_entry_point_does_not_reach() {
    let Some(mut program) = program(
        "the_default_analyzers_find_functions_the_entry_point_does_not_reach",
        &[(0x00, &FUNCTION), (0x06, &FUNCTION), (0x0c, &FUNCTION)],
    ) else {
        return;
    };
    program.set_compiler_spec_id(CompilerSpecID::new(Some("gcc")));
    external_entry(&program, 0x1000);

    analyze(&mut program, default_analyzers());

    assert_eq!(function_entries(&program), vec![0x1000, 0x1006, 0x100c]);
    assert_eq!(instruction_offsets(&program).len(), 12);
}
