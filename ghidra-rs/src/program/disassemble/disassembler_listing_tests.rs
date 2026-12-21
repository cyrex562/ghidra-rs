//! The program path of [`Disassembler`]: flow-following disassembly into a [`ListingStore`],
//! over the toy sleigh language (`decode_tests`) in a real `ProgramDB`'s memory.

use std::sync::{Arc, Mutex, RwLock};

use super::*;
use crate::app::plugin::processors::sleigh::sleigh_instruction_prototype::decode_tests;
use crate::program::database::code::listing_store::ListingStore;
use crate::program::database::mem::MemoryMapDB;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::AddressSet;
use crate::program::model::listing::instruction_record::InstructionView;
use crate::util::task::DummyMonitor;
use crate::program::model::symbol::{RefType, Reference, SourceType};

/// Records every message the disassembler reports.
#[derive(Default)]
struct Messages(Mutex<Vec<String>>);

impl DisassemblerMessageListener for Messages {
    fn disassemble_message_reported(&self, msg: &str) {
        self.0.lock().unwrap().push(msg.to_string());
    }
}

struct Fixture {
    language: Arc<SleighLanguage>,
    program: ProgramDB,
    memory: Arc<RwLock<MemoryMapDB>>,
    listing: ListingStore,
    disassembler: Disassembler,
    messages: Arc<Messages>,
}

impl Fixture {
    /// `code` at 0x1000 (initialized) and 4 uninitialized bytes at 0x2000.
    fn new(code: &[u8]) -> Self {
        Self::with_language(decode_tests::language(), code)
    }

    fn with_language(language: Arc<SleighLanguage>, code: &[u8]) -> Self {
        let program = ProgramDB::new("toy".into(), language.clone()).unwrap();
        let memory = program.get_memory();
        {
            let mut mem = memory.write().unwrap();
            let start = Address::new(language.get_default_space(), 0x1000);
            mem.create_initialized_block("code", &start, Some(&mut &code[..]), code.len() as i64, None, false)
                .unwrap();
            let bss = Address::new(language.get_default_space(), 0x2000);
            Memory::create_uninitialized_block(&mut *mem, "bss", &bss, 4, false).unwrap();
        }
        let messages = Arc::new(Messages::default());
        let factory: Arc<dyn AddressFactory> = SleighLanguage::get_address_factory(&language);
        let disassembler = Disassembler::get_disassembler(
            Arc::clone(&language),
            factory,
            Arc::new(DummyMonitor),
            Some(messages.clone() as Arc<dyn DisassemblerMessageListener>),
        );
        let listing = ListingStore::new(language.clone());
        Fixture { language, program, memory, listing, disassembler, messages }
    }

    fn at(&self, offset: i64) -> Address {
        Address::new(self.language.get_default_space(), offset)
    }

    fn disassemble(&mut self, offset: i64, restricted: Option<&dyn AddressSetView>, follow_flow: bool) -> DisassembleResult {
        let start = self.at(offset);
        let memory = MemoryMapDB::as_memory(&self.memory);
        self.disassembler.disassemble_into(&mut self.listing, None, memory, &start, restricted, None, follow_flow)
    }

    /// (offset, display string) of every instruction, in address order.
    fn instructions(&self) -> Vec<(i64, String)> {
        let mem = self.memory.read().unwrap();
        self.listing
            .instructions_in(&self.at(0), &self.at(0xffff))
            .map(|id| {
                let snapshot = self.listing.snapshot(id, &*mem);
                let view = InstructionView::new(self.listing.record(id), &snapshot);
                (self.listing.record(id).address().offset(), view.display_string())
            })
            .collect()
    }

    fn messages(&self) -> Vec<String> {
        self.messages.0.lock().unwrap().clone()
    }
}

fn set(f: &Fixture, ranges: &[(i64, i64)]) -> AddressSet {
    let mut s = AddressSet::new();
    for (a, b) in ranges {
        s.add_range(&f.at(*a), &f.at(*b));
    }
    s
}

/// ```text
/// 0x1000: 70 04   bz r0, 0x1006
/// 0x1002: 11 2a   mov r1, 0x2a
/// 0x1004: 20 02   jmp 0x1008
/// 0x1006: 61 00   add r1, r0
/// 0x1008: 31 00   ret
/// 0x100a: 11 07   mov r1, 0x7      (unreachable)
/// ```
const FLOWS: [u8; 12] = [0x70, 0x04, 0x11, 0x2a, 0x20, 0x02, 0x61, 0x00, 0x31, 0x00, 0x11, 0x07];

#[test]
fn following_flows_disassembles_every_reachable_instruction() {
    let mut f = Fixture::new(&FLOWS);
    let result = f.disassemble(0x1000, None, true);
    assert_eq!(
        f.instructions(),
        vec![
            (0x1000, "bz r0,0x1006".to_string()),
            (0x1002, "mov r1,0x2a".to_string()),
            (0x1004, "jmp 0x1008".to_string()),
            (0x1006, "add r1,r0".to_string()),
            (0x1008, "ret".to_string()),
        ]
    );
    assert_eq!(result.disassembled, set(&f, &[(0x1000, 0x1009)]));
    assert!(result.errors.is_empty());
    assert!(f.messages().is_empty());
    assert!(!f.disassembler.disassembler_context().is_flow_active());
}

#[test]
fn without_following_flows_only_fall_throughs_are_disassembled() {
    let mut f = Fixture::new(&FLOWS);
    let result = f.disassemble(0x1000, None, false);
    assert_eq!(f.instructions().iter().map(|(a, _)| *a).collect::<Vec<_>>(), vec![0x1000, 0x1002, 0x1004]);
    assert_eq!(result.disassembled, set(&f, &[(0x1000, 0x1005)]));
}

#[test]
fn existing_instructions_are_skipped_and_flows_join_them() {
    let mut f = Fixture::new(&FLOWS);
    let first = f.disassemble(0x1006, None, true);
    assert_eq!(first.disassembled, set(&f, &[(0x1006, 0x1009)]));
    let second = f.disassemble(0x1000, None, true);
    assert_eq!(second.disassembled, set(&f, &[(0x1000, 0x1005)]));
    assert_eq!(f.instructions().len(), 5);
    assert!(second.errors.is_empty(), "{:?}", second.errors);
    // nothing new the third time
    assert!(f.disassemble(0x1000, None, true).disassembled.is_empty());
}

#[test]
fn a_flow_into_the_middle_of_an_instruction_is_a_conflict() {
    // 0x1000: 20 01 jmp 0x1003 ; 0x1002: 11 2a mov r1,0x2a ; 0x1004: 31 00 ret
    let mut f = Fixture::new(&[0x20, 0x01, 0x11, 0x2a, 0x31, 0x00]);
    f.disassemble(0x1002, None, true);
    let result = f.disassemble(0x1000, None, true);
    assert_eq!(result.disassembled, set(&f, &[(0x1000, 0x1001)]));
    assert_eq!(
        result.errors,
        vec![(f.at(0x1003), "Failed to disassemble at ram:0x1003 due to conflicting instruction at ram:0x1002".to_string())]
    );
    assert_eq!(f.instructions().len(), 3);
}

#[test]
fn bytes_that_are_no_instruction_end_the_flow_with_an_error() {
    // mov r1,0x2a ; <bad>
    let mut f = Fixture::new(&[0x11, 0x2a, 0x00, 0x00]);
    let result = f.disassemble(0x1000, None, true);
    assert_eq!(f.instructions(), vec![(0x1000, "mov r1,0x2a".to_string())]);
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.errors[0].0, f.at(0x1002));
}

#[test]
fn delay_slots_are_disassembled_with_their_instruction() {
    // 0x1000: 40 02 jd 0x1004 ; 0x1002: 10 07 mov r0,0x7 (delay slot) ; 0x1004: 31 00 ret
    let mut f = Fixture::new(&[0x40, 0x02, 0x10, 0x07, 0x31, 0x00]);
    let result = f.disassemble(0x1000, None, true);
    assert_eq!(
        f.instructions(),
        vec![
            (0x1000, "jd 0x1004".to_string()),
            (0x1002, "_mov r0,0x7".to_string()),
            (0x1004, "ret".to_string()),
        ]
    );
    assert_eq!(result.disassembled, set(&f, &[(0x1000, 0x1005)]));
}

#[test]
fn the_restricted_set_bounds_disassembly() {
    let mut f = Fixture::new(&FLOWS);
    let restricted = set(&f, &[(0x1000, 0x1005)]);
    let result = f.disassemble(0x1000, Some(&restricted), true);
    assert_eq!(result.disassembled, set(&f, &[(0x1000, 0x1005)]));
    assert!(result.errors.is_empty(), "{:?}", result.errors);
}

#[test]
fn flows_into_uninitialized_memory_are_not_disassembled() {
    // 0x1000: 20 ff jmp 0x1101? no: rel is one byte; use bz to reach past the block end
    // mov r1,0x2a falls through off the end of the block into unmapped memory
    let mut f = Fixture::new(&[0x11, 0x2a]);
    let result = f.disassemble(0x1000, None, true);
    assert_eq!(result.disassembled, set(&f, &[(0x1000, 0x1001)]));
    let at_bss = f.disassemble(0x2000, None, true);
    assert!(at_bss.disassembled.is_empty());
    assert_eq!(
        at_bss.errors,
        vec![(f.at(0x2000), "Disassembly not permitted within uninitialized memory block".to_string())]
    );
    let _ = &f.program;
}

#[test]
fn a_global_context_commit_reaches_the_instruction_it_targets() {
    // 0x1000: setm 0x1002  (TMode=1; globalset(0x1002, TMode)) ; 0x1002: mov r0,0x7 ; 0x1004: ret
    let mut f = Fixture::with_language(decode_tests::context_language(), &[0x80, 0x00, 0x10, 0x07, 0x31, 0x00]);
    let result = f.disassemble(0x1000, None, true);
    assert_eq!(result.disassembled, set(&f, &[(0x1000, 0x1005)]), "{:?}", result.errors);
    let tmode = |f: &Fixture, offset: i64| {
        let id = f.listing.instruction_at(&f.at(offset)).unwrap();
        f.listing.context_value(id).map(RegisterValue::unsigned_value_ignore_mask)
    };
    assert_eq!(tmode(&f, 0x1000), Some(0));
    // the commit is applied to the disassembler context at its target
    assert_eq!(tmode(&f, 0x1002), Some(0x8000_0000));
    // TMode is non-flowing: it does not reach the next instruction
    assert_eq!(tmode(&f, 0x1004), Some(0));
}

/// `/bin/ls` loaded as x86-64 through the language service with image base 0x100000, and its
/// entry point; `None` when the Ghidra distribution or an x86-64 `/bin/ls` is missing.
fn load_bin_ls() -> Option<(Arc<ProgramDB>, Arc<dyn crate::program::model::listing::Program>, Address)> {
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;

    let dist = require_ghidra_distribution("load_bin_ls")?;
    let bytes = std::fs::read("/bin/ls").ok()?;
    load_x86_64_elf(&dist, bytes, "ls")
}

/// One of the checked-in `tests/fixtures/elf/funcs-*` binaries (built from `funcs.c`, see the
/// README there) loaded like [`load_bin_ls`]; `None` (with a `SKIPPED` line) without a distribution.
pub(crate) fn load_funcs_fixture(
    name: &str,
    test: &str,
) -> Option<(Arc<ProgramDB>, Arc<dyn crate::program::model::listing::Program>, Address)> {
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;

    let dist = require_ghidra_distribution(test)?;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf").join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    load_x86_64_elf(&dist, bytes, name)
}

/// `bytes` (an ELF) loaded as x86-64 through the language service (ET_DYN images at base 0x100000,
/// ET_EXEC images at their own link address), plus its entry point; `None` when it is not an x86-64 ELF.
fn load_x86_64_elf(
    dist: &std::path::Path,
    bytes: Vec<u8>,
    name: &str,
) -> Option<(Arc<ProgramDB>, Arc<dyn crate::program::model::listing::Program>, Address)> {
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::SleighLanguageProvider;
    use crate::app::seam_stubs::new_string;
    use crate::app::util::importer::message_log::MessageLog;
    use crate::app::util::opinion::elf_loader::ElfLoader;
    use crate::app::util::opinion::elf_loader_options_factory::IMAGE_BASE_OPTION_NAME;
    use crate::format::elf::elf_test_image::provider;
    use crate::program::model::lang::LanguageID;
    use crate::program::model::listing::Program;
    use crate::program::util::default_language_service::DefaultLanguageService;

    if bytes.len() < 0x40 || bytes[..4] != [0x7f, b'E', b'L', b'F'] || bytes[4] != 2 || bytes[5] != 1 || bytes[18] != 62 {
        return None; // not x86-64
    }
    let e_entry = u64::from_le_bytes(bytes[0x18..0x20].try_into().unwrap());
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    // ET_DYN images and ET_REL objects are rebased to 0x100000; an ET_EXEC image is loaded at the base it links at
    // (an image base option of another value would rebase it, as in Java's ElfProgramBuilder)
    let image_base: u64 = if e_type == 3 || e_type == 1 {
        0x100000
    } else {
        crate::format::elf::elf_header::ElfHeader::new(provider(bytes.clone()), None).unwrap().find_image_base() as u64
    };
    let entry_offset = if e_type == 3 { e_entry + image_base } else { e_entry } as i64;

    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(dist));
    let language = service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap();
    let program = Arc::new(ProgramDB::new(name.into(), language.clone()).unwrap());
    let dyn_program: Arc<dyn Program> = program.clone();
    let log = Arc::new(MessageLog::new());
    let options = vec![new_string(IMAGE_BASE_OPTION_NAME).value(Box::new(format!("{image_base:x}"))).build()];
    ElfLoader::new().load(provider(bytes), &dyn_program, &options, &log, &DummyMonitor).unwrap();
    let entry = Address::new(language.get_default_space(), entry_offset);
    let entries: Vec<i64> =
        dyn_program.get_symbol_table().unwrap().get_external_entry_point_iterator().map(|a| a.offset()).collect();
    // a relocatable object (ET_REL) has no entry point
    assert!(e_type == 1 || entries.contains(&entry_offset), "entry {entry_offset:#x} not in {entries:x?}");
    Some((program, dyn_program, entry))
}

/// Acceptance (milestone C2): `x86:LE:64:default` from the language service over the local
/// Ghidra distribution -> `ProgramDB` -> `/bin/ls` through `ElfLoader` -> disassemble from the
/// ELF entry (`_start`) following flows -> the listing holds the entry's instructions with the
/// x86-64 encodings they must have. Skipped when the distribution or an x86-64 `/bin/ls` is
/// absent.
#[test]
fn bin_ls_disassembles_from_its_entry_point() {
    let Some((program, dyn_program, entry)) = load_bin_ls() else { return };
    let entry_offset = entry.offset();

    let mut disassembler = Disassembler::get_program_disassembler(&program, Arc::new(DummyMonitor), None);
    let result = disassembler.disassemble_program(&program, &entry, None, true);
    assert!(result.disassembled.contains(&entry));
    let count = program.get_listing_store().read().unwrap().num_instructions();
    assert!(count >= 10, "only {count} instructions: {:?}", result.errors);

    let summaries = program.instruction_summaries(&entry, &entry.add_wrap(15));
    assert_eq!(summaries.first().map(|u| u.address.clone()), Some(entry.clone()));
    let units = program.code_units(&entry, &entry.add_wrap(15));
    assert!(units.iter().take(4).all(|u| u.is_instruction()), "{units:#?}");
    // every instruction's bytes are the file's, and the known x86-64 encodings decode as such
    for u in units.iter().filter(|u| u.is_instruction()) {
        assert_eq!(u.bytes.len(), u.length);
        match u.bytes.as_slice() {
            [0xf3, 0x0f, 0x1e, 0xfa] => assert_eq!(u.mnemonic, "ENDBR64"),
            [0x31, 0xed] => assert_eq!((u.mnemonic.as_str(), u.operand_text.as_str()), ("XOR", "EBP,EBP")),
            [0x49, 0x89, 0xd1] => assert_eq!((u.mnemonic.as_str(), u.operand_text.as_str()), ("MOV", "R9,RDX")),
            [0x5e] => assert_eq!((u.mnemonic.as_str(), u.operand_text.as_str()), ("POP", "RSI")),
            [0x48, 0x89, 0xe2] => assert_eq!((u.mnemonic.as_str(), u.operand_text.as_str()), ("MOV", "RDX,RSP")),
            _ => {}
        }
    }
    {
        use crate::program::model::listing::code_unit_format::{CodeUnitFormat, DefaultCodeUnitFormat};
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap();
        let mem = program.get_memory();
        let mem = mem.read().unwrap();
        let fmt = DefaultCodeUnitFormat::new();
        // the program's instructions answer through the Instruction trait, so CodeUnitFormat
        // (the listing's operand rendering) can format them; without references, register and
        // scalar operands read as the default representation
        for id in listing.instructions_in(&entry, &entry.add_wrap(0x10)) {
            let factory = dyn_program.get_address_factory().unwrap();
            let insn = listing.to_instruction(id, &*mem, Some(dyn_program.clone()), factory).unwrap();
            let summary = listing.instruction_summary(id, &*mem);
            if summary.operands.iter().all(|op| !op.contains("0x")) {
                assert_eq!(fmt.get_representation_string(&insn), insn.to_string());
            }
        }
    }
    // a typical glibc _start begins `endbr64; xor ebp,ebp`
    if units[0].bytes == [0xf3, 0x0f, 0x1e, 0xfa] {
        assert_eq!((units[0].length, units[0].mnemonic.as_str()), (4, "ENDBR64"));
        if units[1].bytes == [0x31, 0xed] {
            assert_eq!(units[1].address.offset(), entry_offset + 4);
        }
    }
}

/// Java's `disassemble(AddressSetView, ...)`: every undefined, aligned address of the start set
/// starts a flow, unless an earlier flow already reached it.
#[test]
fn a_start_set_disassembles_from_each_undefined_address() {
    let mut f = Fixture::new(&FLOWS);
    let start_set = set(&f, &[(0x1000, 0x100b)]);
    let memory = MemoryMapDB::as_memory(&f.memory);
    let result = f.disassembler.disassemble_set_into(&mut f.listing, None, memory.clone(), &start_set, None, None, true);
    // 0x1000 reaches 0x1000-0x1009; 0x100a starts its own flow
    assert_eq!(result.disassembled, set(&f, &[(0x1000, 0x100b)]));
    assert_eq!(f.instructions().last().unwrap(), &(0x100a, "mov r1,0x7".to_string()));
    // nothing undefined is left to start from
    let again = f.disassembler.disassemble_set_into(&mut f.listing, None, memory, &start_set, None, None, true);
    assert!(again.disassembled.is_empty());
}

/// (operand index, to offset, type, source, primary) of every reference from `offset`.
fn refs_from(f: &Fixture, offset: i64) -> Vec<(i32, i64, RefType, SourceType, bool)> {
    use crate::program::model::symbol::Reference;
    let refs = f.listing.references();
    let refs = refs.read().unwrap();
    refs.references_from(&f.at(offset))
        .iter()
        .map(|r| (r.operand_index(), r.to_address().offset(), r.reference_type(), r.source(), r.is_primary()))
        .collect()
}

/// `CodeManager.addReferencesForInstruction`: a flow whose address is an operand is a primary
/// default reference on that operand, typed by the instruction's flow; fall-throughs and
/// instructions without addresses get none.
#[test]
fn created_instructions_get_default_flow_references_on_their_operands() {
    let mut f = Fixture::new(&FLOWS);
    f.disassemble(0x1000, None, true);
    assert_eq!(refs_from(&f, 0x1000), vec![(1, 0x1006, RefType::ConditionalJump, SourceType::Default, true)]);
    assert_eq!(refs_from(&f, 0x1004), vec![(0, 0x1008, RefType::UnconditionalJump, SourceType::Default, true)]);
    for plain in [0x1002, 0x1006, 0x1008] {
        assert_eq!(refs_from(&f, plain), vec![], "{plain:#x}");
    }
    let refs = f.listing.references();
    let refs = refs.read().unwrap();
    assert_eq!(refs.len(), 2);
    let to: Vec<i64> = refs.references_to(&f.at(0x1008)).iter().map(|r| {
        use crate::program::model::symbol::Reference;
        r.from_address().offset()
    }).collect();
    assert_eq!(to, vec![0x1004]);
}

/// Java drops a mnemonic jump reference to the next instruction when the instruction falls
/// through, but a flow address an operand shows is an operand reference first, so a branch to the
/// next instruction written as an operand keeps its reference either way.
#[test]
fn a_branch_to_the_next_instruction_written_as_an_operand_is_a_reference() {
    // 0x1000: bz r0,0x1002 ; 0x1002: jmp 0x1004 ; 0x1004: ret
    let mut f = Fixture::new(&[0x70, 0x00, 0x20, 0x00, 0x31, 0x00]);
    f.disassemble(0x1000, None, true);
    assert_eq!(f.instructions().len(), 3);
    assert_eq!(refs_from(&f, 0x1000), vec![(1, 0x1002, RefType::ConditionalJump, SourceType::Default, true)]);
    assert_eq!(refs_from(&f, 0x1002), vec![(0, 0x1004, RefType::UnconditionalJump, SourceType::Default, true)]);
}

/// `CodeManager.clearCodeUnits` removes every reference from the cleared range, from the start
/// of the instruction containing its start, user references included.
#[test]
fn clearing_code_units_removes_the_references_from_them() {
    let mut f = Fixture::new(&FLOWS);
    f.disassemble(0x1000, None, true);
    {
        let refs = f.listing.references();
        let mut refs = refs.write().unwrap();
        refs.add_memory_reference(f.at(0x1002), f.at(0x2000), RefType::Write, SourceType::UserDefined, 0).unwrap();
    }
    // 0x1001 is inside the bz at 0x1000; the range ends inside the mov at 0x1002
    f.listing.clear_code_units(&f.at(0x1001), &f.at(0x1002));
    assert_eq!(f.instructions().iter().map(|(a, _)| *a).collect::<Vec<_>>(), vec![0x1004, 0x1006, 0x1008]);
    assert_eq!(refs_from(&f, 0x1000), vec![]);
    assert_eq!(refs_from(&f, 0x1002), vec![]);
    assert_eq!(refs_from(&f, 0x1004).len(), 1);
    // re-disassembly lays the default reference down again
    f.disassemble(0x1000, None, true);
    assert_eq!(refs_from(&f, 0x1000), vec![(1, 0x1006, RefType::ConditionalJump, SourceType::Default, true)]);
}

/// A `ProgramDB`'s listing maintains its default references in the program's reference store.
#[test]
fn a_program_listing_shares_the_programs_reference_store() {
    let f = Fixture::new(&FLOWS);
    let start = f.at(0x1000);
    let mut disassembler =
        Disassembler::get_disassembler(f.language.clone(), SleighLanguage::get_address_factory(&f.language), Arc::new(DummyMonitor), None);
    let memory = MemoryMapDB::as_memory(&f.memory);
    {
        let listing = f.program.get_listing_store();
        let mut listing = listing.write().unwrap();
        disassembler.disassemble_into(&mut listing, None, memory, &start, None, None, true);
    }
    use crate::program::model::symbol::Reference;
    let from = f.program.references_from(&f.at(0x1004));
    assert_eq!(from.len(), 1);
    assert_eq!(from[0].to_address(), f.at(0x1008));
    assert_eq!(f.program.references_to(&f.at(0x1006)).len(), 1);
    assert!(Arc::ptr_eq(&f.program.get_reference_store(), &f.program.get_listing_store().read().unwrap().references()));
}

/// Acceptance (milestone C3): the `/bin/ls` instructions disassembled from `_start` and from
/// `main` carry the default references Java's `CodeManager` gives them: the `LEA RDI,[main]`
/// operand none (its address is a scalar), the `CALL qword ptr [GOT]` operand a primary read or
/// indirection reference to the GOT slot (no flow reference: the call is computed), direct calls
/// and jumps primary call / jump references on their operand, and nothing is a fall-through
/// reference. Skipped when the distribution or an x86-64 `/bin/ls` is absent.
#[test]
fn bin_ls_instructions_get_javas_default_references() {
    use crate::program::model::symbol::Reference;
    let Some((program, _, entry)) = load_bin_ls() else { return };
    let mut disassembler = Disassembler::get_program_disassembler(&program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program(&program, &entry, None, true);

    let rel32 = |b: &[u8]| i64::from(i32::from_le_bytes(b.try_into().unwrap()));
    let start_units = program.instruction_summaries(&entry, &entry.add_wrap(0x40));
    let (mut saw_lea, mut saw_call) = (None, false);
    for u in &start_units {
        let next = u.address.add_wrap(u.length as i64);
        let refs = program.references_from(&u.address);
        match u.bytes.as_slice() {
            // lea rdi,[rip+disp32]: x86-64's RIP-relative effective address is a constant
            // (a Scalar in the representation) and the instruction has no flows, so Java's
            // CodeManager lays down no default reference (the analyzers add one later)
            [0x48, 0x8d, 0x3d, d @ ..] => {
                assert!(refs.is_empty(), "{u:?} {refs:?}");
                saw_lea = Some(next.add_wrap(rel32(d)));
            }
            // call qword ptr [rip+disp32]
            [0xff, 0x15, d @ ..] => {
                let slot = next.add_wrap(rel32(d));
                assert_eq!(refs.len(), 1, "{refs:?}");
                let r = &refs[0];
                assert_eq!((r.operand_index(), r.to_address(), r.source(), r.is_primary()), (0, slot, SourceType::Default, true));
                assert!(matches!(r.reference_type(), RefType::Read | RefType::Indirection), "{:?}", r.reference_type());
                saw_call = true;
            }
            _ => assert!(refs.is_empty(), "{u:?} {refs:?}"),
        }
    }
    assert!(saw_call, "no CALL [GOT] in _start: {start_units:#?}");

    // direct calls and jumps carry their flow as a primary operand reference, in main and in
    // the C runtime helpers laid out after _start (each start of the range starts a flow)
    let mut checked: Vec<RefType> = Vec::new();
    let mut check = |start: &Address, end: &Address| {
        for u in program.instruction_summaries(start, end) {
            let next = u.address.add_wrap(u.length as i64);
            let refs = program.references_from(&u.address);
            assert!(refs.iter().all(|r| r.reference_type() != RefType::FallThrough && r.source() == SourceType::Default));
            let expected = match u.bytes.as_slice() {
                [0xe8, d @ ..] if d.len() == 4 => Some((next.add_wrap(rel32(d)), RefType::UnconditionalCall)),
                [0xe9, d @ ..] if d.len() == 4 => Some((next.add_wrap(rel32(d)), RefType::UnconditionalJump)),
                [0xeb, d] => Some((next.add_wrap(i64::from(*d as i8)), RefType::UnconditionalJump)),
                [0x70..=0x7f, d] => Some((next.add_wrap(i64::from(*d as i8)), RefType::ConditionalJump)),
                [0x0f, 0x80..=0x8f, d @ ..] if d.len() == 4 => Some((next.add_wrap(rel32(d)), RefType::ConditionalJump)),
                _ => None,
            };
            if let Some((target, ref_type)) = expected {
                let r: Vec<_> =
                    refs.iter().map(|r| (r.operand_index(), r.to_address(), r.reference_type(), r.is_primary())).collect();
                assert_eq!(r, vec![(0, target.clone(), ref_type, true)], "{u:?}");
                assert!(program.references_to(&target).iter().any(|r| r.from_address() == u.address));
                checked.push(ref_type);
            }
        }
    };
    if let Some(main) = saw_lea {
        let mut window = AddressSet::new();
        window.add_range(&main, &main.add_wrap(0x200));
        disassembler.disassemble_program(&program, &main, Some(&window), true);
        check(&main, &main.add_wrap(0x200));
    }
    let (crt_start, crt_end) = (entry.add_wrap(0x26), entry.add_wrap(0x100));
    let mut crt = AddressSet::new();
    crt.add_range(&crt_start, &crt_end);
    {
        let listing = program.get_listing_store();
        let mut listing = listing.write().unwrap();
        let memory = MemoryMapDB::as_memory(&program.get_memory());
        disassembler.disassemble_set_into(&mut listing, None, memory, &crt, Some(&crt), None, true);
    }
    check(&crt_start, &crt_end);
    assert!(
        checked.contains(&RefType::UnconditionalCall) && checked.contains(&RefType::ConditionalJump),
        "too few direct flows checked: {checked:?}"
    );
}

/// Milestone C4: `ProgramDB::operand_display` formats an instruction through `CodeUnitFormat`
/// over the program's stores -- an operand address with a reference reads as the destination's
/// symbol, a dynamic label (`LAB_`) when it has none, the stored label once one is created.
#[test]
fn operand_display_shows_referenced_addresses_by_symbol() {
    use crate::program::model::symbol::SymbolTable;
    let f = Fixture::new(&FLOWS);
    let space = f.language.get_default_space();
    let at = move |offset: i64| Address::new(space.clone(), offset);
    let mut disassembler =
        Disassembler::get_disassembler(f.language.clone(), SleighLanguage::get_address_factory(&f.language), Arc::new(DummyMonitor), None);
    let program = Arc::new(f.program);
    {
        let listing = program.get_listing_store();
        let mut listing = listing.write().unwrap();
        disassembler.disassemble_into(&mut listing, None, MemoryMapDB::as_memory(&program.get_memory()), &at(0x1000), None, None, true);
    }
    // 0x1000: bz r0,0x1006 ; 0x1002: mov r1,0x2a ; 0x1004: jmp 0x1008
    let bz = program.operand_display(&at(0x1000)).unwrap();
    assert_eq!(bz.mnemonic, "bz");
    assert_eq!(bz.operands, vec!["r0".to_string(), "LAB_00001006".to_string()]);
    assert_eq!(bz.operand_field, "r0,LAB_00001006");
    let mov = program.operand_display(&at(0x1002)).unwrap();
    assert_eq!(mov.operand_field, "r1,0x2a", "no reference, default representation");
    assert_eq!(program.operand_display(&at(0x1004)).unwrap().operand_field, "LAB_00001008");

    program.get_symbol_table().write().unwrap().create_label(&at(0x1008), "done", SourceType::UserDefined).unwrap();
    assert_eq!(program.operand_display(&at(0x1004)).unwrap().operand_field, "done");
    assert!(program.operand_display(&at(0x1001)).is_none(), "no instruction starts there");

    // the batch form: every instruction in the range, in address order, as operand_display shows it
    let shown = program.operand_displays(&at(0x1000), &at(0x1005));
    let addresses: Vec<i64> = shown.iter().map(|(a, _)| a.offset()).collect();
    assert_eq!(addresses, [0x1000, 0x1002, 0x1004]);
    for (address, display) in &shown {
        assert_eq!(Some(display), program.operand_display(address).as_ref());
    }
    assert_eq!(shown[2].1.operand_field, "done");
    assert!(program.operand_displays(&at(0x1001), &at(0x1001)).is_empty());
}

/// Acceptance (milestone C4): `/bin/ls` disassembled from `_start` (and the C runtime helpers
/// after it) reads in the listing the way stock Ghidra shows it right after import, before
/// analysis: an operand address with a reference shows the destination's symbol -- a dynamic
/// one where the import creates none (`DAT_` for undefined data, `LAB_` for a jump target,
/// `SUB_` for a call target), `->` and the import for a GOT pointer to one -- and every
/// operand without a reference keeps its default representation.
///
/// `_start`'s call reads `CALL qword ptr [->__libc_start_main]` (milestone C5): the ELF import
/// defines a pointer at the GOT slot, and `CodeUnitFormat` follows a READ reference to a
/// pointer whose single data reference reaches a non-dynamic symbol. References to other
/// defined data read as its dynamic `PTR_...` name. Skipped when the distribution
/// or an x86-64 `/bin/ls` is absent.
#[test]
fn bin_ls_operands_read_as_ghidras_listing_shows_them() {
    use crate::program::model::symbol::{Reference, SymbolTable};
    let Some((program, _, entry)) = load_bin_ls() else { return };
    let mut disassembler = Disassembler::get_program_disassembler(&program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program(&program, &entry, None, true);
    let (crt_start, crt_end) = (entry.add_wrap(0x26), entry.add_wrap(0x100));
    let mut crt = AddressSet::new();
    crt.add_range(&crt_start, &crt_end);
    {
        let listing = program.get_listing_store();
        let mut listing = listing.write().unwrap();
        let memory = MemoryMapDB::as_memory(&program.get_memory());
        disassembler.disassemble_set_into(&mut listing, None, memory, &crt, Some(&crt), None, true);
    }

    // the name Ghidra gives `to`: its stored symbol, else SymbolUtilities.getDynamicName's by
    // the highest reference level to it (a call SUB_, data DAT_, a jump LAB_), except that an
    // instruction start that is not called is a LAB_ (no functions exist before analysis)
    let name_of = |to: &Address| -> String {
        let stored = program.get_symbol_table().read().unwrap().get_primary_symbol(to).unwrap();
        if let Some(symbol) = stored.filter(|s| !s.is_dynamic()) {
            return program.symbol_display_name(symbol.as_ref());
        }
        let is_instruction = program.get_listing_store().read().unwrap().instruction_at(to).is_some();
        let types: Vec<RefType> = program.references_to(to).iter().map(|r| r.reference_type()).collect();
        let prefix = if types.iter().any(|t| t.is_call()) {
            "SUB_"
        } else if is_instruction || !types.iter().any(|t| t.is_data()) {
            "LAB_"
        } else {
            "DAT_"
        };
        format!("{prefix}{:08x}", to.offset())
    };

    // CodeUnitFormat.getExtendedPointerReferenceMarkup: a READ (or indirect) reference to
    // defined data whose only reference is a DATA reference to a non-dynamic symbol reads as
    // `->` and that symbol
    let through_pointer = |to: &Address, ref_type: RefType| -> Option<String> {
        if !(ref_type.is_indirect() || ref_type == RefType::Read) {
            return None;
        }
        program.defined_data_at(to)?;
        let from_pointer = program.references_from(to);
        if from_pointer.len() != 1 || from_pointer[0].reference_type() != RefType::Data {
            return None;
        }
        let target = from_pointer[0].to_address();
        let symbol = program.get_symbol_table().read().unwrap().get_primary_symbol(&target).unwrap()?;
        (!symbol.is_dynamic()).then(|| format!("->{}", program.symbol_display_name(symbol.as_ref())))
    };

    let rel32 = |b: &[u8]| i64::from(i32::from_le_bytes(b.try_into().unwrap()));
    let (mut saw_got_call, mut marked_up) = (false, Vec::new());
    for u in program.instruction_summaries(&entry, &crt_end) {
        let shown = program.operand_display(&u.address).unwrap();
        assert_eq!(shown.mnemonic, u.mnemonic);
        assert_eq!(shown.operands.len(), u.operands.len());
        let refs = program.references_from(&u.address);
        if refs.is_empty() {
            assert_eq!(shown.operand_field, u.operand_text, "{u:?}");
            assert_eq!(shown.operands, u.operands);
            continue;
        }
        assert_eq!(refs.len(), 1, "{u:?} {refs:?}");
        let to = refs[0].to_address();
        let name = match through_pointer(&to, refs[0].reference_type()) {
            Some(name) => name,
            // a reference to other defined data reads as the data's dynamic name (`PTR_...`
            // for a pointer: SymbolUtilities.getDynamicDataName)
            None if program.defined_data_at(&to).is_some() => {
                let symbol = program.get_symbol_table().read().unwrap().get_primary_symbol(&to).unwrap().unwrap();
                assert!(symbol.get_name().starts_with("PTR_"), "{u:?} {}", symbol.get_name());
                symbol.get_name().to_string()
            }
            None => name_of(&to),
        };
        let expected = u.operand_text.replacen(&format!("0x{:x}", to.offset()), &name, 1);
        assert_ne!(expected, u.operand_text, "{u:?} does not show {to}");
        assert_eq!(shown.operand_field, expected, "{u:?}");
        marked_up.push(shown.operand_field.clone());
        if let [0xff, 0x15, d @ ..] = u.bytes.as_slice() {
            let slot = u.address.add_wrap(u.length as i64 + rel32(d));
            assert_eq!(to, slot);
            assert_eq!((shown.mnemonic.as_str(), shown.operand_field.as_str()), ("CALL", "qword ptr [->__libc_start_main]"));
            saw_got_call = true;
        }
    }
    assert!(saw_got_call, "no CALL [GOT] in _start");
    for prefix in ["LAB_", "SUB_", "DAT_", "->"] {
        assert!(marked_up.iter().any(|t| t.contains(prefix)), "no {prefix} operand among {marked_up:?}");
    }
}

/// Acceptance (milestone C5): the ELF import types `/bin/ls`'s GOT slots as pointers (after
/// applying the x86-64 dynamic relocations that fill them), so the slot `_start` calls through
/// is pointer data whose DATA reference reaches `__libc_start_main` in the EXTERNAL block, and
/// `CodeUnitFormat` follows the call's reference through that pointer the way Java's listing
/// shows it: `CALL qword ptr [->__libc_start_main]`. Skipped when the distribution or an x86-64
/// `/bin/ls` is absent.
#[test]
fn bin_ls_start_calls_libc_start_main_through_a_got_pointer() {
    let Some((program, _, entry)) = load_bin_ls() else { return };
    assert_start_calls_libc_start_main_through_a_got_pointer(&program, &entry);
}

/// The ELF import of `__libc_start_main` as stock Ghidra leaves it before analysis, checked on
/// the checked-in PIE fixture so the coverage does not depend on the machine's `/bin/ls`: the
/// import's linkage function is a DEFAULT-source thunk (`ElfProgramBuilder.evaluateElfSymbol`
/// reverts the thunk symbol with `removeSymbolSpecial`), whose `Function`/`Symbol.getName()` is
/// its target's name, so `_start`'s `CALL [GOT]` reads `qword ptr [->__libc_start_main]`.
#[test]
fn pie_fixture_start_calls_libc_start_main_through_a_got_pointer() {
    let Some((program, _, entry)) = load_funcs_fixture("funcs-O0-pie", "pie_fixture_start_calls_libc_start_main")
    else {
        return;
    };
    assert_start_calls_libc_start_main_through_a_got_pointer(&program, &entry);
}

fn assert_start_calls_libc_start_main_through_a_got_pointer(program: &Arc<ProgramDB>, entry: &Address) {
    use crate::program::model::symbol::{Reference, SymbolTable};
    let (program, entry) = (program, entry.clone());
    let mut disassembler = Disassembler::get_program_disassembler(&program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program(&program, &entry, None, true);

    let call = program
        .instruction_summaries(&entry, &entry.add_wrap(0x40))
        .into_iter()
        .find(|u| u.bytes.starts_with(&[0xff, 0x15]))
        .expect("no CALL [GOT] in _start");
    let rel32 = i64::from(i32::from_le_bytes(call.bytes[2..6].try_into().unwrap()));
    let slot = call.address.add_wrap(call.length as i64 + rel32);

    let data = program.defined_data_at(&slot).expect("the GOT slot is not defined data");
    assert!(data.is_pointer());
    assert_eq!(data.length(), 8);
    let refs = program.references_from(&slot);
    assert_eq!(refs.len(), 1, "{refs:?}");
    assert_eq!(refs[0].reference_type(), RefType::Data);
    let target = refs[0].to_address();
    let symbol = program.get_symbol_table().read().unwrap().get_primary_symbol(&target).unwrap().expect("no symbol at the import");
    // the import's thunk keeps a DEFAULT-source symbol (`FUN_<addr>`) and reads as its target:
    // `Symbol.getName()` is `symbol_display_name` here
    assert_eq!(symbol.get_source(), SourceType::Default);
    assert_eq!(program.symbol_display_name(symbol.as_ref()), "__libc_start_main");
    let block = MemoryMapDB::as_memory(&program.get_memory()).get_block(&target).map(|b| b.get_name().to_string());
    assert_eq!(block.as_deref(), Some("EXTERNAL"));

    // every slot of the GOT is a pointer (ElfDefaultGotPltMarkup.processGOT)
    let got = MemoryMapDB::as_memory(&program.get_memory()).get_block(&slot).unwrap();
    assert!(got.get_name().starts_with(".got"));
    let (got_start, got_end) = (got.get_start(), got.get_end());
    let pointers = program.data_summaries(&got_start, &got_end);
    assert_eq!(pointers.len() as i64, (got_end.subtract(&got_start) + 1) / 8);
    assert!(pointers.iter().all(|p| p.mnemonic == "addr" && p.length == 8));

    // the slot's own (dynamic) label, as Java names a pointer to a named symbol
    let label = program.get_symbol_table().read().unwrap().get_primary_symbol(&slot).unwrap().unwrap();
    assert_eq!(label.get_name(), format!("PTR___libc_start_main_{:08x}", slot.offset()));

    let summary = program.data_summaries(&slot, &slot).pop().unwrap();
    assert_eq!((summary.mnemonic.as_str(), summary.operand_text.clone()), ("addr", target.to_string()));

    // the slot itself reads as Java's listing shows a pointer: `addr` and the symbol it reaches
    let pointer = program.operand_display(&slot).unwrap();
    assert_eq!((pointer.mnemonic.as_str(), pointer.operand_field.as_str()), ("addr", "__libc_start_main"));
    assert_eq!(pointer.operands, vec!["__libc_start_main".to_string()]);

    let shown = program.operand_display(&call.address).unwrap();
    assert_eq!((shown.mnemonic.as_str(), shown.operand_field.as_str()), ("CALL", "qword ptr [->__libc_start_main]"));
}

/// Measurement, not an assertion (milestone C6): how long `ProgramDB::operand_display` takes
/// over every instruction disassembled from `/bin/ls`'s entry. Run with
/// `cargo test -p ghidra-rs --lib bin_ls_operand_display_timing -- --ignored --nocapture`.
/// Skipped when the distribution or an x86-64 `/bin/ls` is absent.
#[test]
#[ignore = "measurement; prints timings"]
fn bin_ls_operand_display_timing() {
    use crate::program::model::symbol::SymbolTable;
    let Some((program, _, entry)) = load_bin_ls() else { return };
    let mut disassembler = Disassembler::get_program_disassembler(&program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program(&program, &entry, None, true);
    // the whole of `.text`, as auto-analysis would reach most of it
    let text = MemoryMapDB::as_memory(&program.get_memory()).get_block(&entry).unwrap();
    let mut set = AddressSet::new();
    set.add_range(&text.get_start(), &text.get_end());
    let disassembly = std::time::Instant::now();
    {
        let listing = program.get_listing_store();
        let mut listing = listing.write().unwrap();
        let memory = MemoryMapDB::as_memory(&program.get_memory());
        disassembler.disassemble_set_into(&mut listing, None, memory, &set, Some(&set), None, true);
    }
    println!("disassembled {} in {:?}", text.get_name(), disassembly.elapsed());
    let space = entry.space().clone();
    let (start, end) = (Address::new(space.clone(), 0), Address::new(space, i64::MAX));
    let addresses: Vec<Address> = program.instruction_summaries(&start, &end).into_iter().map(|s| s.address).collect();
    let symbols = {
        let mut it = program.get_symbol_table().read().unwrap().get_all_symbols(false);
        std::iter::from_fn(|| it.next_symbol()).count()
    };
    let begun = std::time::Instant::now();
    let shown = addresses.iter().filter(|a| program.operand_display(a).is_some()).count();
    let elapsed = begun.elapsed();
    println!(
        "operand_display: {shown}/{} instructions, {symbols} stored symbols, {elapsed:?} ({:?}/instruction)",
        addresses.len(),
        elapsed / addresses.len().max(1) as u32
    );
    let begun = std::time::Instant::now();
    let batch = program.operand_displays(&start, &end).len();
    println!("operand_displays: {batch} code units in {:?}", begun.elapsed());
}

// ---------------------------------------------------------------------------------------------
// End-to-end tests on the checked-in fixtures (`tests/fixtures/elf`, built from `funcs.c`). They run
// on every platform that has a Ghidra distribution (they need no `/bin/ls`). Their expected values
// come from `objdump`/`readelf` run on `funcs-O0` by `build.sh`, not from this crate.
// ---------------------------------------------------------------------------------------------

/// `funcs-O0.insns.txt`: `<addr> <length> <MNEMONIC> <direct target | ->` for every `.text` instruction.
const FUNCS_O0_INSNS: &str = include_str!("../../../tests/fixtures/elf/funcs-O0.insns.txt");
/// `funcs-O0.funcs.txt`: `<addr> <size> <name>` for every defined function symbol.
const FUNCS_O0_FUNCS: &str = include_str!("../../../tests/fixtures/elf/funcs-O0.funcs.txt");

/// The functions of `funcs.c` that the tests disassemble and check.
const FUNCS_UNDER_TEST: [&str; 8] = ["_start", "leaf_add", "fact", "triple", "apply", "classify", "die", "main"];

pub(crate) struct ObjdumpInsn {
    pub(crate) addr: i64,
    pub(crate) len: usize,
    pub(crate) mnemonic: String,
    pub(crate) target: Option<i64>,
}

pub(crate) fn objdump_insns() -> Vec<ObjdumpInsn> {
    FUNCS_O0_INSNS
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.trim_end().split(' ').collect();
            ObjdumpInsn {
                addr: i64::from_str_radix(f[0], 16).unwrap(),
                len: f[1].parse().unwrap(),
                mnemonic: f[2].to_string(),
                target: (f[3] != "-").then(|| i64::from_str_radix(f[3], 16).unwrap()),
            }
        })
        .collect()
}

/// (address, size, name) of the functions under test, from `readelf -s`.
pub(crate) fn objdump_funcs() -> Vec<(i64, i64, String)> {
    let funcs: Vec<(i64, i64, String)> = FUNCS_O0_FUNCS
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.trim_end().split(' ').collect();
            (i64::from_str_radix(f[0], 16).unwrap(), f[1].parse().unwrap(), f[2].to_string())
        })
        .filter(|(_, _, n)| FUNCS_UNDER_TEST.contains(&n.as_str()))
        .collect();
    assert_eq!(funcs.len(), FUNCS_UNDER_TEST.len());
    funcs
}

/// The instructions `objdump` lists inside the functions under test.
fn expected_insns() -> Vec<ObjdumpInsn> {
    let funcs = objdump_funcs();
    objdump_insns().into_iter().filter(|i| funcs.iter().any(|(a, s, _)| i.addr >= *a && i.addr < a + s)).collect()
}

/// Disassembles every function of `funcs.c` (each symbol's address is a flow start, as the
/// function-creating analyzers will make them) after the entry.
pub(crate) fn disassemble_funcs(program: &Arc<ProgramDB>, entry: &Address) {
    let mut disassembler = Disassembler::get_program_disassembler(program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program(program, entry, None, true);
    for (addr, _, _) in objdump_funcs() {
        let at = entry.add_wrap(addr - entry.offset());
        disassembler.disassemble_program(program, &at, None, true);
    }
}

/// Ghidra's x86 language spells two mnemonics `objdump` prints under their other name: the
/// zero-flag jumps are `JZ`/`JNZ` (`je`/`jne` in AT&T/GNU spelling). All other mnemonics in
/// `funcs.c` agree.
fn ghidra_mnemonic(objdump: &str) -> String {
    match objdump {
        "JE" => "JZ".to_string(),
        "JNE" => "JNZ".to_string(),
        other => other.to_string(),
    }
}

fn ref_type_for(mnemonic: &str) -> RefType {
    match mnemonic {
        "CALL" => RefType::UnconditionalCall,
        "JMP" => RefType::UnconditionalJump,
        _ => RefType::ConditionalJump,
    }
}

/// `funcs-O0` imports with its sections as blocks and its symbols as labels, and the ELF entry is
/// registered as an external entry point (`load_x86_64_elf` asserts that).
#[test]
fn funcs_o0_import_has_its_blocks_and_symbols() {
    use crate::program::model::symbol::SymbolTable;
    let Some((program, _, entry)) = load_funcs_fixture("funcs-O0", "funcs_o0_import_has_its_blocks_and_symbols") else {
        return;
    };
    assert_eq!(entry.offset(), 0x401070, "readelf: Entry point address 0x401070");
    let memory = MemoryMapDB::as_memory(&program.get_memory());
    let at = |o: i64| entry.add_wrap(o - entry.offset());
    // readelf -S: section start and size
    for (name, start, size) in [
        (".init", 0x401000, 0x1b),
        (".plt", 0x401020, 0x30),
        (".plt.sec", 0x401050, 0x20),
        (".text", 0x401070, 0x2b8),
        (".fini", 0x401328, 0xd),
    ] {
        let block = memory.get_block(&at(start)).unwrap_or_else(|| panic!("no block at {start:#x} for {name}"));
        assert_eq!(block.get_name(), name);
        assert_eq!((block.get_start().offset(), block.get_end().offset()), (start, start + size - 1), "{name}");
    }
    for (addr, _, name) in objdump_funcs() {
        let symbol = program.get_symbol_table().read().unwrap().get_primary_symbol(&at(addr)).unwrap();
        assert_eq!(symbol.map(|s| s.get_name().to_string()), Some(name.clone()), "{addr:#x}");
    }
}

/// Every instruction `objdump -d` shows in the functions of `funcs.c` is disassembled at the same
/// address with the same length and mnemonic, and nothing else is created inside them.
#[test]
fn funcs_o0_disassembles_the_way_objdump_does() {
    let Some((program, _, entry)) = load_funcs_fixture("funcs-O0", "funcs_o0_disassembles_the_way_objdump_does") else {
        return;
    };
    disassemble_funcs(&program, &entry);
    let at = |o: i64| entry.add_wrap(o - entry.offset());
    let expected = expected_insns();
    assert!(expected.len() > 100, "{} expected instructions", expected.len());
    for (addr, size, name) in objdump_funcs() {
        let units = program.instruction_summaries(&at(addr), &at(addr + size - 1));
        let got: Vec<(i64, usize, String)> =
            units.iter().map(|u| (u.address.offset(), u.length, u.mnemonic.to_uppercase())).collect();
        let want: Vec<(i64, usize, String)> = expected
            .iter()
            .filter(|i| i.addr >= addr && i.addr < addr + size)
            .map(|i| (i.addr, i.len, ghidra_mnemonic(&i.mnemonic)))
            .collect();
        assert_eq!(got, want, "function {name}");
    }
}

/// Direct calls and jumps in the functions carry their target as a primary default reference on
/// operand 0, typed by the instruction, exactly where `objdump` shows a direct target; no
/// instruction gets a fall-through reference.
#[test]
fn funcs_o0_direct_flows_carry_the_references_objdump_shows() {
    use crate::program::model::symbol::Reference;
    let Some((program, _, entry)) = load_funcs_fixture("funcs-O0", "funcs_o0_direct_flows_carry_the_references_objdump_shows")
    else {
        return;
    };
    disassemble_funcs(&program, &entry);
    let at = |o: i64| entry.add_wrap(o - entry.offset());
    let mut checked = 0;
    for insn in expected_insns() {
        let refs = program.references_from(&at(insn.addr));
        assert!(refs.iter().all(|r| r.reference_type() != RefType::FallThrough), "{:#x}", insn.addr);
        if let Some(target) = insn.target {
            let got: Vec<_> = refs
                .iter()
                .map(|r| (r.operand_index(), r.to_address().offset(), r.reference_type(), r.source(), r.is_primary()))
                .collect();
            let want = vec![(0, target, ref_type_for(&insn.mnemonic), SourceType::Default, true)];
            assert_eq!(got, want, "{:#x} {}", insn.addr, insn.mnemonic);
            assert!(program.references_to(&at(target)).iter().any(|r| r.from_address() == at(insn.addr)));
            checked += 1;
        }
    }
    let direct = expected_insns().iter().filter(|i| i.target.is_some()).count();
    assert_eq!(checked, direct);
    assert!(direct >= 25, "{direct}");
}

/// With the symbols the compiler left, an operand address that has a reference reads as that
/// symbol (`CALL fact`); `_start`'s `CALL [GOT]` reads through the GOT pointer.
#[test]
fn funcs_o0_operands_read_as_the_symbols_they_reach() {
    let Some((program, _, entry)) = load_funcs_fixture("funcs-O0", "funcs_o0_operands_read_as_the_symbols_they_reach") else {
        return;
    };
    disassemble_funcs(&program, &entry);
    let at = |o: i64| entry.add_wrap(o - entry.offset());
    let funcs = objdump_funcs();
    let mut named = 0;
    for insn in expected_insns().iter().filter(|i| i.mnemonic == "CALL") {
        let Some(target) = insn.target else { continue };
        let Some((_, _, name)) = funcs.iter().find(|(a, _, _)| *a == target) else { continue };
        let shown = program.operand_display(&at(insn.addr)).unwrap();
        assert_eq!((shown.mnemonic.as_str(), shown.operand_field.as_str()), ("CALL", name.as_str()), "{:#x}", insn.addr);
        named += 1;
    }
    assert!(named >= 5, "{named}"); // main calls leaf_add, fact, apply, classify, die; fact calls itself
    let got_call = program.operand_display(&at(0x40108f)).unwrap();
    assert_eq!((got_call.mnemonic.as_str(), got_call.operand_field.as_str()), ("CALL", "qword ptr [->__libc_start_main]"));
}

/// `funcs-O0-stripped` has no function symbols: the same flows read as dynamic labels, `SUB_` for
/// call targets and `LAB_` for jump targets (before analysis creates functions).
#[test]
fn funcs_o0_stripped_operands_read_as_dynamic_labels() {
    use crate::program::model::symbol::SymbolTable;
    let Some((program, _, entry)) =
        load_funcs_fixture("funcs-O0-stripped", "funcs_o0_stripped_operands_read_as_dynamic_labels")
    else {
        return;
    };
    let at = |o: i64| entry.add_wrap(o - entry.offset());
    assert_eq!(entry.offset(), 0x401070);
    // no symbol names `main` once stripped
    let main = program.get_symbol_table().read().unwrap().get_primary_symbol(&at(0x401295)).unwrap();
    assert!(main.map_or(true, |s| s.is_dynamic()));
    let mut disassembler = Disassembler::get_program_disassembler(&program, Arc::new(DummyMonitor), None);
    // `main` is not reachable from `_start`'s flow (its address is only a scalar), so start there
    for start in [0x401070, 0x401295, 0x401171, 0x401156] {
        disassembler.disassemble_program(&program, &at(start), None, true);
    }
    for (addr, expected) in [(0x4012b3, "SUB_00401156"), (0x4012c2, "SUB_00401171"), (0x40118e, "SUB_00401171")] {
        let shown = program.operand_display(&at(addr)).unwrap();
        assert_eq!((shown.mnemonic.as_str(), shown.operand_field.as_str()), ("CALL", expected), "{addr:#x}");
    }
    // `jle 0x401199` in fact
    let shown = program.operand_display(&at(0x401184)).unwrap();
    assert_eq!((shown.mnemonic.as_str(), shown.operand_field.as_str()), ("JLE", "LAB_00401199"));
}

/// The PIE build is rebased to Ghidra's 0x100000 image base: the entry is above the base, and
/// disassembling from it yields `_start`'s first instructions.
#[test]
fn funcs_o0_pie_is_rebased_and_disassembles_from_its_entry() {
    let Some((program, _, entry)) = load_funcs_fixture("funcs-O0-pie", "funcs_o0_pie_is_rebased_and_disassembles_from_its_entry")
    else {
        return;
    };
    assert!(entry.offset() >= 0x100000, "{entry}");
    let mut disassembler = Disassembler::get_program_disassembler(&program, Arc::new(DummyMonitor), None);
    let result = disassembler.disassemble_program(&program, &entry, None, true);
    assert!(result.disassembled.contains(&entry));
    let units = program.instruction_summaries(&entry, &entry.add_wrap(0x20));
    let shown: Vec<(&str, usize)> = units.iter().take(3).map(|u| (u.mnemonic.as_str(), u.length)).collect();
    // objdump -d funcs-O0-pie: endbr64 (4); xor ebp,ebp (2); mov r9,rdx (3)
    assert_eq!(shown, vec![("ENDBR64", 4), ("XOR", 2), ("MOV", 3)]);
}

// ---------------------------------------------------------------------------------------------
// No-return calls (`isNoReturnCall`, `checkForIndirectCallFlow`): a call to a function the
// function store marks no-return gets the CALL_RETURN flow override and falls through nowhere.
// ---------------------------------------------------------------------------------------------

/// x86-64 code at 0x1000 (every case is `call; nop; ret`), a 64-bit GOT slot at 0x2000 holding
/// 0x3000, and an uninitialized "ext" block at 0x3000 for the import:
///
/// ```text
/// 0x1000: e8 fb 00 00 00     call 0x1100
/// 0x1005: 90                 nop            (the call's fall-through)
/// 0x1006: c3                 ret
/// 0x1010: e8 eb 01 00 00     call 0x1200
/// 0x1015: 90 / 0x1016: c3    nop; ret
/// 0x1020: ff 15 d6 0f 00 00  call qword ptr [0x2000]
/// 0x1026: 90 / 0x1027: c3    nop; ret
/// 0x1100, 0x1200:            c3 (ret)
/// ```
fn raw_x86_program(test: &str) -> Option<Arc<ProgramDB>> {
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
        require_ghidra_distribution, SleighLanguageProvider,
    };
    use crate::program::model::data::pointer_data_type::PointerDataType;
    use crate::program::model::data::data_type::DataType;
    use crate::program::model::lang::LanguageID;
    use crate::program::util::default_language_service::DefaultLanguageService;

    let dist = require_ghidra_distribution(test)?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let language = service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap();
    let program = Arc::new(ProgramDB::new("raw".into(), language.clone()).unwrap());
    let space = language.get_default_space();
    let at = |o: i64| Address::new(space.clone(), o);

    let mut code = vec![0u8; 0x300];
    for (offset, bytes) in [
        (0x00, &[0xe8, 0xfb, 0x00, 0x00, 0x00, 0x90, 0xc3][..]),
        (0x10, &[0xe8, 0xeb, 0x01, 0x00, 0x00, 0x90, 0xc3]),
        (0x20, &[0xff, 0x15, 0xd6, 0x0f, 0x00, 0x00, 0x90, 0xc3]),
        (0x100, &[0xc3]),
        (0x200, &[0xc3]),
    ] {
        code[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
    let got = 0x3000u64.to_le_bytes();
    {
        let memory = program.get_memory();
        let mut mem = memory.write().unwrap();
        mem.create_initialized_block("code", &at(0x1000), Some(&mut &code[..]), code.len() as i64, None, false).unwrap();
        mem.create_initialized_block("got", &at(0x2000), Some(&mut &got[..]), 8, None, false).unwrap();
        Memory::create_uninitialized_block(&mut *mem, "ext", &at(0x3000), 0x10, false).unwrap();
    }
    let pointer: Arc<dyn DataType> = Arc::new(PointerDataType::new_with(None::<Arc<dyn DataType>>, 8, None).unwrap());
    program.create_data(&at(0x2000), pointer).unwrap();
    Some(program)
}

/// Creates a one-address function `name` at `entry`, optionally marked no-return.
fn make_function(
    program: &ProgramDB,
    name: &str,
    entry: &Address,
    no_return: bool,
) -> crate::program::database::function::FunctionId {
    let id = program
        .create_function(name, entry, &AddressSet::from_address(entry.clone()), SourceType::UserDefined)
        .unwrap();
    if no_return {
        assert!(program.get_function_store().write().unwrap().set_no_return(id, true));
    }
    id
}

/// The addresses of the program's instructions, in order.
fn instruction_offsets(program: &ProgramDB) -> Vec<i64> {
    let space = program.get_language().get_default_space();
    let (start, end) = (Address::new(space.clone(), 0), Address::new(space, 0xffff));
    program.instruction_summaries(&start, &end).into_iter().map(|u| u.address.offset()).collect()
}

fn disassemble_from(program: &Arc<ProgramDB>, offset: i64) -> DisassembleResult {
    let start = Address::new(program.get_language().get_default_space(), offset);
    let mut disassembler = Disassembler::get_program_disassembler(program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program(program, &start, None, true)
}

#[test]
fn a_call_to_a_no_return_function_does_not_fall_through() {
    let Some(program) = raw_x86_program("a_call_to_a_no_return_function_does_not_fall_through") else { return };
    let at = |o: i64| Address::new(program.get_language().get_default_space(), o);
    make_function(&program, "doesnt_return", &at(0x1100), true);
    disassemble_from(&program, 0x1000);
    // the nop after the call is not disassembled, and neither is the call's destination
    assert_eq!(instruction_offsets(&program), vec![0x1000]);

    // the override is stored on the instruction, and its call reference is typed by it
    {
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap();
        let id = listing.instruction_at(&at(0x1000)).unwrap();
        assert_eq!(listing.record(id).flow_override(), FlowOverride::CallReturn);
        let memory = program.get_memory();
        let memory = memory.read().unwrap();
        let snapshot = listing.snapshot(id, &*memory);
        let view = InstructionView::new(listing.record(id), &snapshot);
        assert_eq!(view.flow_type(), RefType::CallTerminator);
        assert!(!view.has_fallthrough());
    }
    let refs = program.references_from(&at(0x1000));
    assert_eq!(refs.len(), 1);
    assert_eq!((refs[0].to_address(), refs[0].reference_type()), (at(0x1100), RefType::UnconditionalCall));
}

#[test]
fn a_call_to_a_returning_function_falls_through_and_is_followed() {
    let Some(program) = raw_x86_program("a_call_to_a_returning_function_falls_through_and_is_followed") else { return };
    let at = |o: i64| Address::new(program.get_language().get_default_space(), o);
    make_function(&program, "returns", &at(0x1200), false);
    disassemble_from(&program, 0x1010);
    assert_eq!(instruction_offsets(&program), vec![0x1010, 0x1015, 0x1016, 0x1200]);
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap();
    let id = listing.instruction_at(&at(0x1010)).unwrap();
    assert_eq!(listing.record(id).flow_override(), FlowOverride::None);
}

#[test]
fn a_call_to_an_address_without_a_function_falls_through() {
    let Some(program) = raw_x86_program("a_call_to_an_address_without_a_function_falls_through") else { return };
    disassemble_from(&program, 0x1000);
    assert_eq!(instruction_offsets(&program), vec![0x1000, 0x1005, 0x1006, 0x1100]);
}

#[test]
fn marking_a_function_no_return_does_not_rewrite_instructions_already_disassembled() {
    let Some(program) = raw_x86_program("marking_a_function_no_return_does_not_rewrite_instructions_already_disassembled")
    else {
        return;
    };
    let at = |o: i64| Address::new(program.get_language().get_default_space(), o);
    let id = make_function(&program, "f", &at(0x1100), false);
    disassemble_from(&program, 0x1000);
    assert_eq!(instruction_offsets(&program), vec![0x1000, 0x1005, 0x1006, 0x1100]);
    assert!(program.get_function_store().write().unwrap().set_no_return(id, true));
    disassemble_from(&program, 0x1000);
    assert_eq!(instruction_offsets(&program), vec![0x1000, 0x1005, 0x1006, 0x1100]);
}

#[test]
fn a_call_to_a_thunk_of_a_no_return_function_does_not_fall_through() {
    let Some(program) = raw_x86_program("a_call_to_a_thunk_of_a_no_return_function_does_not_fall_through") else {
        return;
    };
    let at = |o: i64| Address::new(program.get_language().get_default_space(), o);
    let target = make_function(&program, "exit", &at(0x3000), true);
    // `Function.hasNoReturn` of a thunk reads the thunked function's flag
    program
        .create_thunk_function(
            "exit_thunk",
            &at(0x1100),
            &AddressSet::from_address(at(0x1100)),
            target,
            SourceType::UserDefined,
        )
        .unwrap();
    disassemble_from(&program, 0x1000);
    assert_eq!(instruction_offsets(&program), vec![0x1000]);
}

/// `getReferencedFunction`: the function at an address, or the one a pointer there references
/// (the pointer's primary reference), which is how an indirect call reaches its import.
#[test]
fn a_pointer_resolves_to_the_function_it_references() {
    let Some(program) = raw_x86_program("a_pointer_resolves_to_the_function_it_references") else { return };
    let at = |o: i64| Address::new(program.get_language().get_default_space(), o);
    make_function(&program, "exit", &at(0x3000), true);
    let memory = MemoryMapDB::as_memory(&program.get_memory());
    let initialized = memory.get_loaded_and_initialized_address_set();
    let functions = program.get_function_store();
    let functions = functions.read().unwrap();
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap();
    let constraints = ListingConstraints {
        listing: &listing,
        memory: &*memory,
        initialized: &*initialized,
        restricted: None,
        follow_flow: true,
        functions: Some(&functions),
    };
    // the GOT slot at 0x2000 is a pointer to the function at 0x3000
    let through_pointer = constraints.referenced_function(&at(0x2000)).expect("pointer reaches the function");
    assert_eq!(through_pointer.entry(), &at(0x3000));
    assert!(functions.has_no_return(through_pointer.id()));
    // the function itself, and addresses that are neither a function nor data
    assert_eq!(constraints.referenced_function(&at(0x3000)).map(|f| f.entry().clone()), Some(at(0x3000)));
    assert!(constraints.referenced_function(&at(0x1000)).is_none());
    // only a call straight to the function is a no-return call
    assert!(constraints.is_no_return_call(&at(0x3000)));
    assert!(!constraints.is_no_return_call(&at(0x2000)));
}

/// Java's `checkForIndirectCallFlow` needs an operand typed as an indirection, which sleigh
/// gives only when the call's p-code uses the operand's handle itself as its target. x86's
/// `call [GOT]` loads the target first, so Java leaves it a plain call: it falls through even
/// when the import is no-return (the PLT stub's function is what carries the flag there).
#[test]
fn an_x86_call_through_a_got_slot_is_not_an_indirect_flow_in_java_either() {
    let Some(program) = raw_x86_program("an_x86_call_through_a_got_slot_is_not_an_indirect_flow_in_java_either") else {
        return;
    };
    let at = |o: i64| Address::new(program.get_language().get_default_space(), o);
    make_function(&program, "exit", &at(0x3000), true);
    disassemble_from(&program, 0x1020);
    assert_eq!(instruction_offsets(&program), vec![0x1020, 0x1026, 0x1027]);
}

#[test]
fn a_call_through_a_pointer_to_nothing_known_falls_through() {
    let Some(program) = raw_x86_program("a_call_through_a_pointer_to_nothing_known_falls_through") else { return };
    disassemble_from(&program, 0x1020);
    assert_eq!(instruction_offsets(&program), vec![0x1020, 0x1026, 0x1027]);
}

/// `die` in `funcs.c` ends in `call exit@plt`; the bytes after it are `main`. With the PLT stub
/// (`.plt.sec` 0x401060) a no-return function, the disassembly of `die` stops at that call:
/// `objdump` shows `call 401060 <exit@plt>` as `die`'s last instruction (0x401290), and the next
/// instruction (0x401295) is `main`'s own `endbr64`.
#[test]
fn funcs_o0_die_stops_at_its_call_to_exit() {
    let test = "funcs_o0_die_stops_at_its_call_to_exit";
    // objdump -d: the call is the last instruction of die, at 0x401290, to the PLT stub
    let insns = objdump_insns();
    let call = insns.iter().find(|i| i.addr == 0x401290).unwrap();
    assert_eq!((call.mnemonic.as_str(), call.target), ("CALL", Some(0x401060)));
    assert!(insns.iter().any(|i| i.addr == 0x401295 && i.mnemonic == "ENDBR64"), "main follows die");

    // without the flag, flow follows the call and falls through into main's first bytes
    let Some((program, _, entry)) = load_funcs_fixture("funcs-O0", test) else { return };
    let at = |o: i64| entry.add_wrap(o - entry.offset());
    disassemble_funcs_from(&program, &at(0x401263));
    assert!(program.instruction_summaries(&at(0x401290), &at(0x401290)).iter().any(|u| u.mnemonic == "CALL"));
    assert!(!program.instruction_summaries(&at(0x401295), &at(0x401295)).is_empty(), "falls through into main");

    // fresh import: the PLT stub is the function `exit`, marked no-return
    let Some((program, _, entry)) = load_funcs_fixture("funcs-O0", test) else { return };
    let at = |o: i64| entry.add_wrap(o - entry.offset());
    let stub = at(0x401060);
    let body = AddressSet::from_range(AddressRange::new(stub.clone(), at(0x40106f)));
    let exit = program.create_function("exit", &stub, &body, SourceType::UserDefined).unwrap();
    assert!(program.get_function_store().write().unwrap().set_no_return(exit, true));
    disassemble_funcs_from(&program, &at(0x401263));

    let die = program.instruction_summaries(&at(0x401263), &at(0x401294));
    assert_eq!(die.last().map(|u| (u.address.offset(), u.mnemonic.as_str())), Some((0x401290, "CALL")));
    assert!(program.instruction_summaries(&at(0x401295), &at(0x4012a0)).is_empty(), "nothing falls through");
    assert!(program.instruction_summaries(&stub, &stub).is_empty(), "the call's destination is not followed");
    // every instruction before the call is objdump's
    let want: Vec<i64> = insns.iter().filter(|i| (0x401263..0x401295).contains(&i.addr)).map(|i| i.addr).collect();
    assert_eq!(die.iter().map(|u| u.address.offset()).collect::<Vec<_>>(), want);
    let refs = program.references_from(&at(0x401290));
    assert_eq!(refs.len(), 1);
    assert_eq!((refs[0].to_address(), refs[0].reference_type()), (stub, RefType::UnconditionalCall));
}

fn disassemble_funcs_from(program: &Arc<ProgramDB>, start: &Address) {
    let mut disassembler = Disassembler::get_program_disassembler(program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program(program, start, None, true);
}

/// The data-driven analyzer part end to end: the ELF list marks the functions named `_exit` (not
/// `puts`), and the next disassembly stops after a call to it.
#[test]
fn marking_known_no_return_functions_makes_the_disassembler_stop_after_them() {
    use crate::app::plugin::core::analysis::no_return_function_analyzer::{
        mark_known_no_return_functions, NoReturnFunctionNames,
    };
    use crate::app::plugin::core::analysis::non_returning_function_names::ProgramFacts;

    let Some(program) = raw_x86_program("marking_known_no_return_functions_makes_the_disassembler_stop_after_them")
    else {
        return;
    };
    let at = |o: i64| Address::new(program.get_language().get_default_space(), o);
    make_function(&program, "_exit", &at(0x1100), false);
    make_function(&program, "puts", &at(0x1200), false);
    let facts = ProgramFacts {
        executable_format: "Executable and Linking Format (ELF)".into(),
        compiler_spec_id: "gcc".into(),
        compiler: "unknown".into(),
    };
    let names = NoReturnFunctionNames::for_program(&facts).unwrap();
    assert_eq!(mark_known_no_return_functions(&program, &names), vec![at(0x1100)]);
    {
        let functions = program.get_function_store();
        let functions = functions.read().unwrap();
        assert!(functions.has_no_return(functions.function_at(&at(0x1100)).unwrap().id()));
        assert!(!functions.has_no_return(functions.function_at(&at(0x1200)).unwrap().id()));
    }

    disassemble_from(&program, 0x1000);
    disassemble_from(&program, 0x1010);
    assert_eq!(instruction_offsets(&program), vec![0x1000, 0x1010, 0x1015, 0x1016, 0x1200]);
}
