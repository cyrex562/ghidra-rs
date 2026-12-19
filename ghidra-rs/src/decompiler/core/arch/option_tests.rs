//! Tests of the option commands (`options.cc`): the defaults of `Architecture::resetDefaultsInternal`,
//! each command, and the decoding of an `<optionslist>`.

use crate::decompiler::core::actions::standard_database;
use crate::decompiler::core::arch::{on_or_off, Architecture, OptionDatabase, SPLIT_ARRAY, SPLIT_POINTER, SPLIT_STRUCT};
use crate::decompiler::core::flow::{FlowOptions, NoFunctions};
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

use std::sync::Arc;

use super::tests::toy;

/// `<name>content</name>` (a command with one parameter given as content).
fn simple(e: &mut PackedEncode<Vec<u8>>, name: ElementId, content: &str) {
    e.open_element(name).unwrap();
    e.write_string(ATTRIB_CONTENT, content).unwrap();
    e.close_element(name).unwrap();
}

#[test]
fn the_defaults_are_those_of_reset_defaults_internal() {
    let program = toy(0x100);
    let arch = Architecture::from_program(&program).unwrap();
    assert_eq!(arch.trim_recurse_max(), 5);
    assert_eq!(arch.max_implied_ref(), 2);
    assert_eq!(arch.max_term_duplication(), 2);
    assert_eq!(arch.max_instructions(), 100_000);
    assert!(arch.infer_pointers());
    assert!(arch.analyze_for_loops());
    assert!(!arch.readonly_propagate());
    assert!(!arch.nan_ignore_all());
    assert!(arch.nan_ignore_compare());
    assert_eq!(arch.alias_block_level(), 2);
    assert_eq!(arch.split_datatype_config(), SPLIT_STRUCT | SPLIT_ARRAY | SPLIT_POINTER);
    assert_eq!(arch.max_jumptable_size(), 1024);
}

#[test]
fn on_and_off_parse_as_c_does() {
    assert!(on_or_off("").unwrap());
    assert!(on_or_off("on").unwrap());
    assert!(!on_or_off("off").unwrap());
    assert!(on_or_off("maybe").is_err());
}

#[test]
fn the_commands_set_the_fields_of_the_architecture() {
    let program = toy(0x100);
    let mut arch = Architecture::from_program(&program).unwrap();
    let mut set = |name: &str, p1: &str, p2: &str, p3: &str| OptionDatabase::set(&mut arch, None, name, p1, p2, p3);

    assert_eq!(set("readonly", "on", "", "").unwrap(), "Read-only memory locations now propagate as constants");
    assert!(set("readonly", "", "", "").is_err(), "the parameter is required");
    assert_eq!(set("inferconstptr", "off", "", "").unwrap(), "Constant pointers must now be set explicitly");
    assert_eq!(set("analyzeforloops", "off", "", "").unwrap(), "Recovery of for-loops is off");
    assert_eq!(set("jumptablemax", "0x20", "", "").unwrap(), "Maximum jumptable size set to 0x20");
    assert!(set("jumptablemax", "0", "", "").is_err());
    assert!(set("jumptablemax", "lots", "", "").is_err());
    assert_eq!(set("aliasblock", "all", "", "").unwrap(), "Alias block level set to all");
    assert_eq!(set("aliasblock", "all", "", "").unwrap(), "Alias block level unchanged");
    assert!(set("aliasblock", "most", "", "").is_err());
    assert!(set("aliasblock", "", "", "").is_err());
    assert_eq!(set("maxinstruction", "0100", "", "").unwrap(), "Maximum instructions per function set");
    assert!(set("maxinstruction", "-3", "", "").is_err());
    assert_eq!(set("splitdatatype", "struct", "pointer", "").unwrap(), "Split data-type configuration set");
    assert_eq!(set("splitdatatype", "struct", "pointer", "").unwrap(), "Split data-type configuration unchanged");
    assert!(set("splitdatatype", "union", "", "").is_err());
    assert_eq!(set("nanignore", "all", "", "").unwrap(), "Nan ignore configuration set to: all");
    assert!(set("nanignore", "some", "", "").is_err());
    assert_eq!(set("protoeval", "default", "", "").unwrap(), "Set current evaluation to default");
    assert!(set("protoeval", "", "", "").is_err(), "the model is required");
    assert!(set("protoeval", "__nosuchmodel", "", "").is_err(), "the model must exist");
    assert!(set("braceformat", "same", "", "").is_err(), "an option this database does not carry");

    assert_eq!(arch.eval_current_model(), arch.default_model(), "`default` replaces the evaluation model with the default one");
    assert!(arch.readonly_propagate());
    assert!(!arch.infer_pointers());
    assert!(!arch.analyze_for_loops());
    assert_eq!(arch.max_jumptable_size(), 0x20);
    assert_eq!(arch.alias_block_level(), 3);
    assert_eq!(arch.max_instructions(), 0o100, "a leading zero is octal, as for a C++ stream without a base");
    assert_eq!(arch.split_datatype_config(), SPLIT_STRUCT | SPLIT_POINTER);
    assert!(arch.nan_ignore_all() && arch.nan_ignore_compare());
    OptionDatabase::set(&mut arch, None, "nanignore", "compare", "", "").unwrap();
    assert!(!arch.nan_ignore_all() && arch.nan_ignore_compare());
    OptionDatabase::set(&mut arch, None, "nanignore", "none", "", "").unwrap();
    assert!(!arch.nan_ignore_all() && !arch.nan_ignore_compare());
}

#[test]
fn an_options_list_is_decoded_into_the_fields() {
    let program = toy(0x100);
    let mut arch = Architecture::from_program(&program).unwrap();
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_OPTIONSLIST).unwrap();
    simple(&mut e, ELEM_JUMPTABLEMAX, "77");
    simple(&mut e, ELEM_ALIASBLOCK, "none");
    simple(&mut e, ELEM_INFERCONSTPTR, "off");
    // a command with its parameters as children
    e.open_element(ELEM_SPLITDATATYPE).unwrap();
    simple(&mut e, ELEM_PARAM1, "array");
    simple(&mut e, ELEM_PARAM2, "pointer");
    e.close_element(ELEM_SPLITDATATYPE).unwrap();
    simple(&mut e, ELEM_READONLY, "on");
    e.close_element(ELEM_OPTIONSLIST).unwrap();
    let decoder = PackedDecode::new(arch.spaces().marshal_factory(), e.into_inner());
    OptionDatabase::decode(&mut arch, None, &decoder).unwrap();
    assert_eq!(arch.max_jumptable_size(), 77);
    assert_eq!(arch.alias_block_level(), 0);
    assert!(!arch.infer_pointers());
    assert_eq!(arch.split_datatype_config(), SPLIT_ARRAY | SPLIT_POINTER);
    assert!(arch.readonly_propagate());
}

#[test]
fn an_unknown_element_in_an_options_list_is_an_error() {
    let program = toy(0x100);
    let mut arch = Architecture::from_program(&program).unwrap();
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_OPTIONSLIST).unwrap();
    simple(&mut e, ELEM_STRUCTALIGN, "4");
    e.close_element(ELEM_OPTIONSLIST).unwrap();
    let decoder = PackedDecode::new(arch.spaces().marshal_factory(), e.into_inner());
    assert!(OptionDatabase::decode(&mut arch, None, &decoder).is_err());
}

#[test]
fn the_toggling_commands_change_the_root_action() {
    let program = toy(0x100);
    let mut arch = Architecture::from_program(&program).unwrap();
    let mut acts = standard_database(&arch, Arc::new(NoFunctions), FlowOptions::default()).unwrap();
    acts.derive_action_allow_missing("decompile").unwrap();
    acts.set_current("decompile").unwrap();
    let enabled = |acts: &crate::decompiler::core::action::ActionDatabase, rule: &str| {
        acts.get_current().and_then(|a| a.get_sub_rule(rule)).is_some_and(|r| !r.base().is_disabled())
    };
    // the data-type splitting groups are on by default, "pointer" included
    assert!(acts.get_group("decompile").unwrap().contains("splitcopy"));
    OptionDatabase::set(&mut arch, Some(&mut acts), "splitdatatype", "", "", "").unwrap();
    assert!(!acts.get_group("decompile").unwrap().contains("splitcopy"));
    assert!(!acts.get_group("decompile").unwrap().contains("splitpointer"));
    OptionDatabase::set(&mut arch, Some(&mut acts), "splitdatatype", "struct", "", "").unwrap();
    assert!(acts.get_group("decompile").unwrap().contains("splitcopy"));
    assert!(!acts.get_group("decompile").unwrap().contains("splitpointer"));
    OptionDatabase::set(&mut arch, Some(&mut acts), "splitdatatype", "struct", "pointer", "").unwrap();
    assert!(acts.get_group("decompile").unwrap().contains("splitpointer"));
    // the NaN rule is switched off when nothing is ignored
    OptionDatabase::set(&mut arch, Some(&mut acts), "nanignore", "none", "", "").unwrap();
    assert!(!enabled(&acts, "ignorenan"));
    OptionDatabase::set(&mut arch, Some(&mut acts), "nanignore", "all", "", "").unwrap();
    assert!(enabled(&acts, "ignorenan"));
}

#[test]
fn the_maximum_number_of_instructions_reaches_the_flow_of_a_database() {
    let program = toy(0x100);
    let mut arch = Architecture::from_program(&program).unwrap();
    OptionDatabase::set(&mut arch, None, "maxinstruction", "1234", "", "").unwrap();
    assert_eq!(arch.max_instructions(), 1234);
    // `standard_database` takes the limit from the architecture; it builds with the new value
    assert!(standard_database(&arch, Arc::new(NoFunctions), FlowOptions::default()).is_ok());
}
