//! Tests for the Mach-O function starts analyzer. The ones that load a fixture skip without a
//! Ghidra distribution.

use super::*;
use crate::app::services::analyzer::Analyzer;
use crate::program::model::address::factory::AddressFactory;
use crate::app::plugin::processors::sleigh::sleigh_language_provider::{require_ghidra_distribution, SleighLanguageProvider};
use crate::app::util::opinion::macho_loader::MachoLoader;
use crate::program::model::lang::LanguageID;
use crate::program::util::default_language_service::DefaultLanguageService;
use crate::util::task::DummyMonitor;

/// `funcs-x86_64-O0` with its `LC_FUNCTION_STARTS` (empty as zig links it) filled with the starts
/// of `_leaf_add`, `_fact` and `_apply` (deltas from the `__TEXT` base: 0x15d0, +0x20, +0x40).
fn fixture_with_function_starts() -> Vec<u8> {
    let mut bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/macho/funcs-x86_64-O0")).unwrap();
    // find the LC_FUNCTION_STARTS command (0x26)
    let ncmds = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let mut at = 32;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let size = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
        if cmd == 0x26 {
            let dataoff = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap()) as usize;
            let deltas: [u8; 5] = [0xd0, 0x2b, 0x20, 0x40, 0];
            bytes[dataoff..dataoff + deltas.len()].copy_from_slice(&deltas);
            bytes[at + 12..at + 16].copy_from_slice(&(deltas.len() as u32).to_le_bytes());
            return bytes;
        }
        at += size;
    }
    panic!("no LC_FUNCTION_STARTS");
}

#[test]
fn the_analyzer_is_a_default_byte_analyzer_for_mach_o_after_function_id() {
    let analyzer = MachoFunctionStartsAnalyzer::new();
    assert_eq!(Analyzer::get_name(&analyzer), "Mach-O Function Starts");
    assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::ByteAnalyzer);
    assert_eq!(Analyzer::get_priority(&analyzer), AnalysisPriority::function_id_analysis().after());
}

#[test]
fn function_starts_create_the_functions_that_are_valid_subroutines() {
    let Some(dist) = require_ghidra_distribution("function_starts_create_the_functions_that_are_valid_subroutines") else {
        return;
    };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let language = service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap();
    let db = Arc::new(ProgramDB::new("funcs".into(), language).unwrap());
    let id = db.compatible_compiler_spec_ids().into_iter().find(|id| id.get_id_as_string() == "gcc").unwrap();
    db.set_compiler_spec_id(id);
    let program: Arc<dyn Program> = db.clone();
    let bytes = fixture_with_function_starts();
    MachoLoader::new()
        .load(Rc::new(ByteArrayProvider::new(bytes)), &program, &[], &Arc::new(MessageLog::new()), &DummyMonitor)
        .unwrap();

    assert!(AbstractAnalyzer::can_analyze(&MachoFunctionStartsAnalyzer::new(), program.as_ref()));
    let space = db.get_language().get_address_factory().get_default_address_space().unwrap();
    let function_at = |addr: i64| db.get_function_store().read().unwrap().function_at(&space.address(addr)).is_some();
    assert!(!function_at(0x1_0000_15d0) && !function_at(0x1_0000_15f0), "the load alone creates neither");

    let mut handle = db.shared_handle();
    let mut set = AddressSet::new();
    set.add_range(&space.address(0x1_0000_0000), &space.address(0x1_0000_1fff));
    let mut analyzer = MachoFunctionStartsAnalyzer::new();
    let mut log = MessageLog::new();
    assert!(AbstractAnalyzer::added(&mut analyzer, &mut handle, &set, &DummyMonitor, &mut log).unwrap());

    for start in [0x1_0000_15d0_i64, 0x1_0000_15f0, 0x1_0000_1630] {
        assert!(function_at(start), "no function at {start:#x}");
    }
}

#[test]
fn a_program_without_function_starts_is_left_alone() {
    let Some(dist) = require_ghidra_distribution("a_program_without_function_starts_is_left_alone") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let language = service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap();
    let db = Arc::new(ProgramDB::new("funcs".into(), language).unwrap());
    let program: Arc<dyn Program> = db.clone();
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/macho/funcs-x86_64-O0")).unwrap();
    MachoLoader::new()
        .load(Rc::new(ByteArrayProvider::new(bytes)), &program, &[], &Arc::new(MessageLog::new()), &DummyMonitor)
        .unwrap();
    let before = db.get_function_store().read().unwrap().functions().count();
    let space = db.get_language().get_address_factory().get_default_address_space().unwrap();
    let mut set = AddressSet::new();
    set.add_range(&space.address(0x1_0000_0000), &space.address(0x1_0000_1fff));
    let mut handle = db.shared_handle();
    assert!(AbstractAnalyzer::added(&mut MachoFunctionStartsAnalyzer::new(), &mut handle, &set, &DummyMonitor, &mut MessageLog::new()).unwrap());
    assert_eq!(db.get_function_store().read().unwrap().functions().count(), before);
}
