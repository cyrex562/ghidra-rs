//! A loaded fixture for the relocation handler tests: a program with the Mach-O in memory and its
//! header.

use std::rc::Rc;
use std::sync::Arc;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{require_ghidra_distribution, SleighLanguageProvider};
use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
use crate::app::util::bin::byte_provider::ByteProvider;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::opinion::macho_loader::MachoLoader;
use crate::format::macho::commands::symbol_table_command::SymbolTableCommand;
use crate::format::macho::mach_header::MachHeader;
use crate::format::macho::relocation_info::RelocationInfo;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::factory::AddressFactory;
use crate::program::model::address::Address;
use crate::program::model::lang::LanguageID;
use crate::program::model::listing::Program;
use crate::program::model::mem::Memory;
use crate::program::util::default_language_service::DefaultLanguageService;
use crate::util::task::DummyMonitor;

/// The program and parsed header of fixture `name`; `None` without a Ghidra distribution.
pub(crate) fn loaded(test: &str, name: &str, language: &str, cspec: &str) -> Option<(Arc<ProgramDB>, MachHeader)> {
    let dist = require_ghidra_distribution(test)?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let lang = service.get_sleigh_language(&LanguageID::new(language).unwrap()).unwrap();
    let db = Arc::new(ProgramDB::new(name.into(), lang).unwrap());
    let id = db.compatible_compiler_spec_ids().into_iter().find(|id| id.get_id_as_string() == cspec).unwrap();
    db.set_compiler_spec_id(id);
    let bytes = std::fs::read(format!("{}/tests/fixtures/macho/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let provider: Rc<dyn ByteProvider> = Rc::new(ByteArrayProvider::new(bytes));
    let program: Arc<dyn Program> = db.clone();
    MachoLoader::new().load(Rc::clone(&provider), &program, &[], &Arc::new(MessageLog::new()), &DummyMonitor).unwrap();
    let mut header = MachHeader::new(provider).unwrap();
    header.parse().unwrap();
    Some((db, header))
}

/// A relocation info of `r_type` and `length` against symbol index `symbol`, external or not.
pub(crate) fn info(symbol: i32, r_type: i32, length: i32, pc_relative: bool, external: bool) -> RelocationInfo {
    let i2 = symbol | (i32::from(pc_relative) << 24) | (length << 25) | (i32::from(external) << 27) | (r_type << 28);
    RelocationInfo::decode(0, i2, false)
}

/// An external relocation of `r_type` and `length` against symbol index `symbol`.
pub(crate) fn external(symbol: i32, r_type: i32, length: i32, pc_relative: bool) -> RelocationInfo {
    info(symbol, r_type, length, pc_relative, true)
}

/// The index in the symbol table of the symbol named `name`.
pub(crate) fn symbol_index(header: &MachHeader, name: &str) -> i32 {
    let table = header.get_first_load_command::<SymbolTableCommand>().unwrap();
    table.get_symbols().iter().position(|s| s.get_string() == name).unwrap() as i32
}

/// The `n`th address of the writable `__data` section.
pub(crate) fn data_address(program: &ProgramDB, header: &MachHeader, n: i64) -> Address {
    let section = header.get_section("__DATA", "__data").unwrap();
    program.get_language().get_address_factory().get_default_address_space().unwrap().address(section.get_address() + n)
}

/// Writes `bytes` at `addr`.
pub(crate) fn poke(program: &ProgramDB, addr: &Address, bytes: &[u8]) {
    program.get_memory_mut().unwrap().set_bytes(addr, bytes).unwrap();
}

/// Reads `n` bytes at `addr`.
pub(crate) fn peek(program: &ProgramDB, addr: &Address, n: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; n];
    program.get_memory().read().unwrap().get_bytes(addr, &mut bytes);
    bytes
}
