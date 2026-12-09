//! Tests of the exception handling models and commands on a hand-built 32-bit program, after
//! Java's `EHModelTest`s (which use a program of a real binary): one function with a `FuncInfo`
//! (version 1) that has a two entry unwind map (one action), a one entry try block map and one
//! catch all handler.

use crate::app::cmd::data::abstract_create_data_background_cmd::CreateDataBackgroundCmd;
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::exception_handling::create_eh_func_info_background_cmd::CreateEhFuncInfoBackgroundCmd;
use crate::app::cmd::data::exception_handling::eh_catch_handler_model::EhCatchHandlerModel;
use crate::app::cmd::data::exception_handling::eh_function_info_model::{EhFunctionInfoModel, FuncInfoError};
use crate::app::cmd::data::exception_handling::eh_try_block_model::EhTryBlockModel;
use crate::app::cmd::data::exception_handling::eh_unwind_model::EhUnwindModel;
use crate::app::plugin::core::analysis::test_support::{at, program_of_language, Block};
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::opinion::pe_loader::PE_NAME;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::lang::CompilerSpecID;
use crate::util::task::DummyMonitor;

pub(crate) const RDATA: i64 = 0x40_3000;
pub(crate) const FUNC_INFO: i64 = RDATA;
pub(crate) const UNWIND_MAP: i64 = RDATA + 0x20;
pub(crate) const TRY_BLOCK_MAP: i64 = RDATA + 0x40;
pub(crate) const HANDLER_MAP: i64 = RDATA + 0x60;
pub(crate) const TEXT: i64 = 0x40_1000;
pub(crate) const ACTION: i64 = TEXT;
pub(crate) const CATCH: i64 = TEXT + 0x10;

fn put(bytes: &mut [u8], at_offset: i64, value: u32) {
    let index = (at_offset - RDATA) as usize;
    bytes[index..index + 4].copy_from_slice(&value.to_le_bytes());
}

/// A 32-bit Visual Studio PE with the exception handling data of one function in `.rdata` and the
/// bodies of its unwind action and catch handler in `.text`.
pub(crate) fn eh_program(test: &str) -> Option<ProgramDB> {
    let mut rdata = vec![0u8; 0x100];
    // FuncInfo (version 1): magic, maxState, pUnwindMap, nTryBlocks, pTryBlockMap, nIPMapEntries, pIPToStateMap
    put(&mut rdata, FUNC_INFO, 0x19930520);
    put(&mut rdata, FUNC_INFO + 4, 2);
    put(&mut rdata, FUNC_INFO + 8, UNWIND_MAP as u32);
    put(&mut rdata, FUNC_INFO + 12, 1);
    put(&mut rdata, FUNC_INFO + 16, TRY_BLOCK_MAP as u32);
    // UnwindMapEntry: toState, action
    put(&mut rdata, UNWIND_MAP, u32::MAX);
    put(&mut rdata, UNWIND_MAP + 4, ACTION as u32);
    put(&mut rdata, UNWIND_MAP + 8, 0);
    put(&mut rdata, UNWIND_MAP + 12, 0);
    // TryBlockMapEntry: tryLow, tryHigh, catchHigh, nCatches, pHandlerArray
    put(&mut rdata, TRY_BLOCK_MAP, 0);
    put(&mut rdata, TRY_BLOCK_MAP + 4, 0);
    put(&mut rdata, TRY_BLOCK_MAP + 8, 1);
    put(&mut rdata, TRY_BLOCK_MAP + 12, 1);
    put(&mut rdata, TRY_BLOCK_MAP + 16, HANDLER_MAP as u32);
    // HandlerType: adjectives (catch all), pType, dispCatchObj, addressOfHandler
    put(&mut rdata, HANDLER_MAP, 0x40);
    put(&mut rdata, HANDLER_MAP + 4, 0);
    put(&mut rdata, HANDLER_MAP + 8, 0);
    put(&mut rdata, HANDLER_MAP + 12, CATCH as u32);
    // two functions: push ebp; mov ebp, esp; pop ebp; ret
    let mut text = vec![0xccu8; 0x30];
    for start in [0usize, 0x10] {
        text[start..start + 5].copy_from_slice(&[0x55, 0x8b, 0xec, 0x5d, 0xc3]);
    }
    let program = program_of_language(
        test,
        "x86:LE:32:default",
        &[Block { name: ".rdata", start: RDATA, bytes: &rdata, execute: false }, Block { name: ".text", start: TEXT, bytes: &text, execute: true }],
    )?;
    program.set_executable_format(PE_NAME);
    program.set_compiler("visualstudio:unknown");
    program.set_compiler_spec_id(CompilerSpecID::new(Some("windows")));
    Some(program)
}

fn type_name(program: &ProgramDB, offset: i64) -> Option<String> {
    program.defined_data_at(&at(program, offset)).map(|d| d.data_type().get_name().to_string())
}

#[test]
fn the_function_info_model_reads_its_maps() {
    let Some(program) = eh_program("the_function_info_model_reads_its_maps") else { return };
    let mut model = EhFunctionInfoModel::new(&program, at(&program, FUNC_INFO), DataValidationOptions::new());
    model.validate().expect("a valid FuncInfo");
    model.validate_counts(16000).unwrap();
    model.validate_locations_in_same_block().unwrap();
    assert_eq!(model.get_version_number(), 1);
    assert_eq!(model.get_magic_number().unwrap(), 0x19930520);
    assert_eq!(model.get_bbt_flags().unwrap(), 0);
    // `FuncInfo` of 3 unsigned ints, an int and 3 pointers
    assert_eq!(model.get_data_type().unwrap().get_name(), "FuncInfo");
    assert_eq!(model.get_data_type_length(), 28);
    assert_eq!(model.get_data_type().unwrap().get_length(), 28);
    assert_eq!(model.get_unwind_count().unwrap(), 2);
    assert_eq!(model.get_unwind_map_address().unwrap(), Some(at(&program, UNWIND_MAP)));
    assert_eq!(model.get_component_address_of_unwind_map_address().unwrap(), at(&program, FUNC_INFO + 8));
    assert_eq!(model.get_try_block_count().unwrap(), 1);
    assert_eq!(model.get_try_block_map_address().unwrap(), Some(at(&program, TRY_BLOCK_MAP)));
    // the map is unused: no count, a null pointer
    assert_eq!(model.get_ip_to_state_count().unwrap(), 0);
    assert_eq!(model.get_ip_to_state_map_address().unwrap(), None);
    // a version 1 structure has neither an ES type list nor EH flags, and (32 bit) no UnwindHelp
    assert!(matches!(model.get_es_type_list_address(), Err(FuncInfoError::Undefined(_))));
    assert!(matches!(model.get_eh_flags(), Err(FuncInfoError::Undefined(_))));
    assert!(matches!(model.get_unwind_help_displacement(), Err(FuncInfoError::Undefined(_))));
    assert!(model.to_string().contains("magicNum: 0x19930520"));
}

#[test]
fn a_function_info_needs_a_valid_magic_number_and_a_map() {
    let Some(program) = eh_program("a_function_info_needs_a_valid_magic_number_and_a_map") else { return };
    // the unwind map is not a FuncInfo
    let mut model = EhFunctionInfoModel::new(&program, at(&program, UNWIND_MAP), DataValidationOptions::new());
    assert!(model.validate().is_err());
    assert_eq!(model.get_version_number(), -1);
    assert!(model.get_data_type().is_none());
    assert_eq!(model.get_data_type_length(), 0);
    assert!(model.get_magic_number().is_err());
}

#[test]
fn the_map_models_read_their_entries() {
    let Some(program) = eh_program("the_map_models_read_their_entries") else { return };
    let mut unwind = EhUnwindModel::new(&program, 2, at(&program, UNWIND_MAP), DataValidationOptions::new());
    unwind.validate().expect("a valid unwind map");
    assert_eq!(unwind.get_data_type_length(), 8);
    assert_eq!(unwind.get_to_state(0).unwrap(), -1);
    assert_eq!(unwind.get_action_address(0).unwrap(), Some(at(&program, ACTION)));
    assert_eq!(unwind.get_component_address_of_action_address(1).unwrap(), at(&program, UNWIND_MAP + 12));
    // a null action is no action
    assert_eq!(unwind.get_action_address(1).unwrap(), None);
    assert!(unwind.get_to_state(2).is_err());

    let mut try_blocks = EhTryBlockModel::new(&program, 1, at(&program, TRY_BLOCK_MAP), DataValidationOptions::new());
    try_blocks.validate().expect("a valid try block map");
    assert_eq!(try_blocks.get_data_type_length(), 20);
    assert_eq!((try_blocks.get_try_low(0).unwrap(), try_blocks.get_try_high(0).unwrap(), try_blocks.get_catch_high(0).unwrap()), (0, 0, 1));
    assert_eq!(try_blocks.get_catch_handler_count(0).unwrap(), 1);
    assert_eq!(try_blocks.get_catch_handler_map_address(0).unwrap(), Some(at(&program, HANDLER_MAP)));

    let mut handlers = EhCatchHandlerModel::new(&program, 1, at(&program, HANDLER_MAP), DataValidationOptions::new());
    handlers.validate().expect("a valid handler map");
    assert_eq!(handlers.get_data_type_length(), 16);
    assert_eq!(handlers.get_catch_handler_address(0).unwrap(), Some(at(&program, CATCH)));
    assert_eq!(handlers.get_type_descriptor_address(0).unwrap(), None);
    assert!(handlers.get_type_descriptor_model(0).unwrap().is_none());
    assert!(handlers.get_modifiers(0).unwrap().is_all_catch());
    assert_eq!(handlers.get_catch_handler_name(0).unwrap(), "Catch_All");
    assert_eq!(handlers.get_catch_object_displacement(0).unwrap().get_signed_value(), 0);
}

#[test]
fn a_handler_map_needs_valid_catch_handlers() {
    let Some(program) = eh_program("a_handler_map_needs_valid_catch_handlers") else { return };
    // the unwind map's second entry has no action where a handler is expected
    let mut handlers = EhCatchHandlerModel::new(&program, 1, at(&program, UNWIND_MAP), DataValidationOptions::new());
    let error = handlers.validate().expect_err("no catch handler");
    assert!(error.to_string().contains("doesn't refer to a valid location for a catch handler for entry 0"), "{error}");
}

#[test]
fn the_func_info_command_creates_the_data_labels_and_functions() {
    let Some(program) = eh_program("the_func_info_command_creates_the_data_labels_and_functions") else { return };
    let mut cmd = CreateEhFuncInfoBackgroundCmd::new(at(&program, FUNC_INFO));
    assert!(cmd.apply_to(&program, &DummyMonitor), "{:?}", cmd.state().status_msg());
    assert_eq!(type_name(&program, FUNC_INFO).as_deref(), Some("FuncInfo"));
    assert_eq!(type_name(&program, UNWIND_MAP).as_deref(), Some("UnwindMapEntry[2]"));
    assert_eq!(type_name(&program, TRY_BLOCK_MAP).as_deref(), Some("TryBlockMapEntry"));
    assert_eq!(type_name(&program, HANDLER_MAP).as_deref(), Some("HandlerType"));
    // the action and the handler get a label and a function each
    assert_eq!(program.function_name_at(&at(&program, ACTION)).as_deref(), Some("Unwind@00401000"));
    assert_eq!(program.function_name_at(&at(&program, CATCH)).as_deref(), Some("Catch_All@00401010"));
}

#[test]
fn a_label_named_for_the_unwind_action_survives_an_existing_default_function() {
    use crate::program::model::address::AddressSet;
    use crate::program::model::symbol::SourceType;
    let Some(program) = eh_program("a_label_survives_an_existing_default_function") else { return };
    let entry = at(&program, ACTION);
    let body = AddressSet::from_start_end(entry.clone(), entry.clone());
    program.create_function("FUN_00401000", &entry, &body, SourceType::Default).unwrap();
    let mut cmd = CreateEhFuncInfoBackgroundCmd::new(at(&program, FUNC_INFO));
    assert!(cmd.apply_to(&program, &DummyMonitor), "{:?}", cmd.state().status_msg());
    assert_eq!(program.function_name_at(&entry).as_deref(), Some("Unwind@00401000"));
}
