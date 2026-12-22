//! `ListingStore` tests over the toy sleigh language (`decode_tests`), in a real `ProgramDB`'s
//! memory.

use super::*;
use crate::app::plugin::processors::sleigh::sleigh_instruction_prototype::decode_tests;
use crate::program::database::mem::MemoryMapDB;
use crate::program::model::lang::language::Language;
use std::sync::RwLock;

/// ```text
/// 0x1000: 11 2a   mov r1, 0x2a
/// 0x1002: 61 00   add r1, r0
/// 0x1004: 20 05   jmp 0x100b
/// 0x1006: 31 00   ret
/// ```
const CODE: [u8; 8] = [0x11, 0x2a, 0x61, 0x00, 0x20, 0x05, 0x31, 0x00];

struct Fixture {
    language: Arc<SleighLanguage>,
    // keeps the program (and so the memory's database) alive
    _program: crate::program::database::program_db::ProgramDB,
    memory: Arc<RwLock<MemoryMapDB>>,
    store: ListingStore,
}

impl Fixture {
    /// `CODE` at 0x1000 (initialized), and an uninitialized block of 4 bytes at 0x2000.
    fn new() -> Self {
        let language = decode_tests::language();
        let program = crate::program::database::program_db::ProgramDB::new("toy".into(), language.clone()).unwrap();
        let memory = program.get_memory();
        {
            let mut mem = memory.write().unwrap();
            let start = Address::new(language.get_default_space(), 0x1000);
            mem.create_initialized_block("code", &start, Some(&mut &CODE[..]), CODE.len() as i64, None, false)
                .unwrap();
            let bss = Address::new(language.get_default_space(), 0x2000);
            Memory::create_uninitialized_block(&mut *mem, "bss", &bss, 4, false).unwrap();
        }
        let store = ListingStore::new(language.clone());
        Fixture { language, _program: program, memory, store }
    }

    fn at(&self, offset: i64) -> Address {
        Address::new(self.language.get_default_space(), offset)
    }

    fn proto(&self, offset: i64) -> SharedPrototype {
        let addr = self.at(offset);
        let start = (offset - 0x1000) as usize;
        let buf = Arc::new(ByteMemBufferImpl::new(addr, CODE[start..].to_vec(), true));
        Arc::new(self.language.parse_prototype(buf, Vec::new(), false).unwrap())
    }

    fn create(&mut self, offset: i64) -> Result<InstructionId, CodeUnitInsertionException> {
        let proto = self.proto(offset);
        let at = self.at(offset);
        let memory = Arc::clone(&self.memory);
        let mem = memory.read().unwrap();
        self.store.create_instruction(&*mem, at, proto, None, 0, FlowOverride::None)
    }

    fn units(&self, start: i64, end: i64) -> Vec<CodeUnitSummary> {
        let mem = self.memory.read().unwrap();
        self.store.code_units(&*mem, &self.at(start), &self.at(end)).collect()
    }
}

#[test]
fn a_created_instruction_is_found_at_and_within_its_range() {
    let mut f = Fixture::new();
    let id = f.create(0x1000).unwrap();
    assert_eq!(f.store.instruction_at(&f.at(0x1000)), Some(id));
    assert_eq!(f.store.instruction_at(&f.at(0x1001)), None);
    assert_eq!(f.store.instruction_containing(&f.at(0x1001)), Some(id));
    assert_eq!(f.store.instruction_containing(&f.at(0x1002)), None);
    assert_eq!(f.store.num_instructions(), 1);
    assert_eq!(f.store.record(id).length(), 2);
    assert!(f.store.context_value(id).is_none());

    let mem = f.memory.read().unwrap();
    let snapshot = f.store.snapshot(id, &*mem);
    let view = InstructionView::new(f.store.record(id), &snapshot);
    assert_eq!(view.display_string(), "mov r1,0x2a");
}

#[test]
fn neighbours_are_found_in_address_order() {
    let mut f = Fixture::new();
    let a = f.create(0x1000).unwrap();
    let c = f.create(0x1006).unwrap();
    let b = f.create(0x1002).unwrap();
    assert_eq!(f.store.instruction_after(&f.at(0x1000)), Some(b));
    assert_eq!(f.store.instruction_after(&f.at(0x1003)), Some(c));
    assert_eq!(f.store.instruction_after(&f.at(0x1006)), None);
    assert_eq!(f.store.instruction_before(&f.at(0x1006)), Some(b));
    assert_eq!(f.store.instruction_before(&f.at(0x1000)), None);
    assert_eq!(f.store.instructions_in(&f.at(0x1000), &f.at(0x1006)).collect::<Vec<_>>(), vec![a, b, c]);
    assert_ne!(a, b, "ids are never reused");
}

#[test]
fn overlapping_an_instruction_is_a_conflict_with_javas_message() {
    let mut f = Fixture::new();
    f.create(0x1002).unwrap();
    let err = f.create(0x1002).unwrap_err();
    assert_eq!(err.message(), "Conflicting instruction exists at address ram:0x1002 to ram:0x1003");
    // an instruction whose end overlaps the next one's start
    let proto = f.proto(0x1000);
    let mem = f.memory.read().unwrap();
    let at = f.at(0x1001);
    let err = f.store.create_instruction(&*mem, at, proto, None, 0, FlowOverride::None).unwrap_err();
    assert_eq!(err.message(), "Conflicting instruction exists at address ram:0x1002 to ram:0x1003");
}

#[test]
fn an_instruction_must_lie_in_memory() {
    let mut f = Fixture::new();
    let proto = f.proto(0x1006);
    let mem = f.memory.read().unwrap();
    let err = f.store.create_instruction(&*mem, f.at(0x1007), proto.clone(), None, 0, FlowOverride::None).unwrap_err();
    assert_eq!(err.message(), "Insufficent memory at address ram:0x1007 (length: 2 bytes)");
    // longer than the prototype: no override, but the longer range must lie in memory (Java)
    let err = f.store.create_instruction(&*mem, f.at(0x1006), proto.clone(), None, 3, FlowOverride::None).unwrap_err();
    assert_eq!(err.message(), "Insufficent memory at address ram:0x1006 (length: 3 bytes)");
    assert_eq!(
        f.store.create_instruction(&*mem, f.at(0x1006), proto.clone(), None, -1, FlowOverride::None).unwrap_err().message(),
        "Negative length not permitted"
    );
    let id = f.store.create_instruction(&*mem, f.at(0x1006), proto, None, 1, FlowOverride::None).unwrap();
    assert_eq!((f.store.record(id).length(), f.store.record(id).parsed_length()), (1, 2));
}

#[test]
fn clearing_removes_every_instruction_the_range_touches() {
    let mut f = Fixture::new();
    f.create(0x1000).unwrap();
    f.create(0x1002).unwrap();
    let c = f.create(0x1004).unwrap();
    assert!(!f.store.is_undefined(&f.at(0x1001), &f.at(0x1001)));
    f.store.clear_code_units(&f.at(0x1001), &f.at(0x1002));
    assert!(f.store.is_undefined(&f.at(0x1000), &f.at(0x1003)));
    assert_eq!(f.store.instruction_at(&f.at(0x1004)), Some(c));
    assert_eq!(f.store.num_instructions(), 1);
}

#[test]
fn code_units_walk_instructions_and_undefined_bytes_in_address_order() {
    let mut f = Fixture::new();
    let mov = f.create(0x1000).unwrap();
    let jmp = f.create(0x1004).unwrap();
    let units = f.units(0x1001, 0x1007);
    let rows: Vec<(i64, usize, Vec<u8>, &str, String)> = units
        .iter()
        .map(|u| (u.address.offset(), u.length, u.bytes.clone(), u.mnemonic.as_str(), u.operand_text.clone()))
        .collect();
    assert_eq!(
        rows,
        vec![
            // the instruction containing the start comes first
            (0x1000, 2, vec![0x11, 0x2a], "mov", "r1,0x2a".to_string()),
            (0x1002, 1, vec![0x61], "??", "61h".to_string()),
            (0x1003, 1, vec![0x00], "??", "00h".to_string()),
            (0x1004, 2, vec![0x20, 0x05], "jmp", "0x100b".to_string()),
            (0x1006, 1, vec![0x31], "??", "31h".to_string()),
            (0x1007, 1, vec![0x00], "??", "00h".to_string()),
        ]
    );
    assert_eq!(units[0].kind, CodeUnitKind::Instruction(mov));
    assert_eq!(units[0].operands, vec!["r1".to_string(), "0x2a".to_string()]);
    assert_eq!(units[3].kind, CodeUnitKind::Instruction(jmp));
    assert!(units[3].is_instruction());
    assert_eq!(units[1].kind, CodeUnitKind::Undefined);
    assert_eq!(units[1].operands, vec!["61h".to_string()]);
}

#[test]
fn code_units_skip_gaps_between_blocks_and_show_uninitialized_bytes_as_unknown() {
    let f = Fixture::new();
    let units = f.units(0x1006, 0x2001);
    assert_eq!(
        units.iter().map(|u| (u.address.offset(), u.bytes.clone(), u.operand_text.clone())).collect::<Vec<_>>(),
        vec![
            (0x1006, vec![0x31], "31h".to_string()),
            (0x1007, vec![0x00], "00h".to_string()),
            (0x2000, vec![], "??".to_string()),
            (0x2001, vec![], "??".to_string()),
        ]
    );
    assert!(f.units(0x3000, 0x3010).is_empty());
}

#[test]
fn instruction_summaries_list_only_instructions_in_the_range() {
    let mut f = Fixture::new();
    f.create(0x1000).unwrap();
    f.create(0x1004).unwrap();
    f.create(0x1006).unwrap();
    let mem = f.memory.read().unwrap();
    let rows: Vec<(i64, String, String)> = f
        .store
        .instruction_summaries(&*mem, &f.at(0x1001), &f.at(0x1004))
        .map(|u| (u.address.offset(), u.mnemonic, u.operand_text))
        .collect();
    // starts at or after the range start: the instruction containing 0x1001 is not included
    assert_eq!(rows, vec![(0x1004, "jmp".to_string(), "0x100b".to_string())]);
    assert_eq!(f.store.instruction_summaries(&*mem, &f.at(0x1000), &f.at(0x1fff)).count(), 3);
}

#[test]
fn undefined_ranges_are_initialized_memory_without_instructions() {
    let mut f = Fixture::new();
    f.create(0x1002).unwrap();
    let mut set = crate::program::model::address::AddressSet::new();
    set.add_range(&f.at(0x0ff0), &f.at(0x2003));
    let mem = f.memory.read().unwrap();
    let undefined = f.store.undefined_ranges(&*mem, &set);
    let mut expected = crate::program::model::address::AddressSet::new();
    expected.add_range(&f.at(0x1000), &f.at(0x1001));
    expected.add_range(&f.at(0x1004), &f.at(0x1007));
    assert_eq!(undefined, expected);
}

#[test]
fn a_snapshot_answers_repeated_queries_from_its_cached_parser_context() {
    let mut f = Fixture::new();
    let id = f.create(0x1004).unwrap();
    let mem = f.memory.read().unwrap();
    let snapshot = f.store.snapshot(id, &*mem);
    assert!(snapshot.own_context.get().is_none());
    let view = InstructionView::new(f.store.record(id), &snapshot);
    assert_eq!(view.display_string(), "jmp 0x100b");
    assert!(matches!(snapshot.own_context.get(), Some(Some(_))), "the sleigh context is cached");
    // answered again from the cache, identically
    assert_eq!(view.display_string(), "jmp 0x100b");
    assert_eq!(view.operand_address(0).unwrap().offset(), 0x100b);
}

/// A stored instruction handed out as an `Instruction` trait object (over an owned snapshot),
/// for the code that asks instructions questions through the trait (`CodeUnitFormat`, p-code).
#[test]
fn a_stored_instruction_answers_through_the_instruction_trait() {
    use crate::program::model::listing::instruction::Instruction;
    use crate::program::model::listing::code_unit::CodeUnit;
    let mut f = Fixture::new();
    let id = f.create(0x1004).unwrap();
    let factory: Arc<dyn crate::program::model::address::AddressFactory> =
        SleighLanguage::get_address_factory(&f.language);
    let mem = f.memory.read().unwrap();
    let insn = f.store.to_instruction(id, &*mem, None, factory.clone()).expect("no length override");
    assert_eq!(insn.get_mnemonic_string(), "jmp");
    assert_eq!(insn.get_length(), 2);
    assert_eq!(insn.get_min_address().offset(), 0x1004);
    assert_eq!(insn.get_flows().unwrap()[0].offset(), 0x100b);
    assert_eq!(insn.to_string(), "jmp 0x100b");

    // a length-overridden record has no faithful pseudo form
    let proto = f.proto(0x1000);
    let short = f.store.create_instruction(&*mem, f.at(0x1000), proto, None, 1, FlowOverride::None).unwrap();
    assert!(f.store.to_instruction(short, &*mem, None, factory).is_none());
}

// ---- defined data (CodeManager.createCodeUnit(Address, DataType, int)) ----

/// Pointers and integers at 0x3000: a pointer to 0x1006, a null pointer, then 0x12345678.
const DATA: [u8; 12] = [0x00, 0x00, 0x10, 0x06, 0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78];

impl Fixture {
    fn with_data() -> Self {
        let f = Fixture::new();
        {
            let mut mem = f.memory.write().unwrap();
            mem.create_initialized_block("data", &f.at(0x3000), Some(&mut &DATA[..]), DATA.len() as i64, None, false)
                .unwrap();
        }
        f
    }

    fn create_data(&mut self, offset: i64, dt: Arc<dyn DataType>) -> Result<DefinedData, CodeUnitInsertionException> {
        let memory = Arc::clone(&self.memory);
        let mem = memory.read().unwrap();
        let at = self.at(offset);
        self.store.create_data(&*mem, at, dt, -1)
    }
}

fn pointer32() -> Arc<dyn DataType> {
    Arc::new(crate::program::model::data::pointer_data_type::PointerDataType::new_with(None::<Arc<dyn DataType>>, 4, None).unwrap())
}

fn dword() -> Arc<dyn DataType> {
    Arc::new(crate::program::model::data::dword_data_type::DWordDataType::new(None))
}

#[test]
fn an_unsized_pointer_takes_the_size_of_its_address_space() {
    use crate::program::model::data::pointer_data_type::PointerDataType;
    let mut f = Fixture::with_data();
    let unsized_pointer: Arc<dyn DataType> = Arc::new(PointerDataType::new(None));
    let data = f.create_data(0x3000, unsized_pointer).unwrap();
    assert_eq!(data.data_type().get_name(), "pointer");
    assert_eq!(data.length() as i32, f.at(0x3000).space().pointer_size());
    assert!(data.is_pointer());
}

#[test]
fn creating_data_can_clear_the_undefined_data_in_the_way_but_not_other_data() {
    use crate::program::model::data::undefined::get_undefined_data_type;
    let mut f = Fixture::with_data();
    // an undefined4 at 0x3000 and an undefined8 at 0x3004
    f.create_data(0x3000, get_undefined_data_type(4)).unwrap();
    f.create_data(0x3004, get_undefined_data_type(8)).unwrap();
    // a plain create conflicts with it ...
    assert!(f.create_data(0x3002, dword()).is_err());
    // ... a clearing one removes both undefined units it overlaps
    {
        let memory = Arc::clone(&f.memory);
        let mem = memory.read().unwrap();
        let at = f.at(0x3002);
        f.store.create_data_clearing_undefined(&*mem, at, dword(), -1).unwrap();
    }
    assert!(f.store.defined_data_at(&f.at(0x3000)).is_none());
    assert_eq!(f.store.defined_data_at(&f.at(0x3002)).map(|d| d.length()), Some(4));
    assert_eq!(f.store.num_defined_data(), 1);
    // data that is not undefined still conflicts, and is left alone
    f.create_data(0x3006, pointer32()).unwrap();
    let memory = Arc::clone(&f.memory);
    let mem = memory.read().unwrap();
    let at = f.at(0x3008);
    assert!(f.store.create_data_clearing_undefined(&*mem, at, dword(), -1).is_err());
    assert!(f.store.defined_data_at(&f.at(0x3006)).is_some());
}

#[test]
fn a_dynamic_data_type_measures_itself_from_the_bytes_at_the_address() {
    use crate::program::model::data::terminated_string_data_type::TerminatedStringDataType;
    let mut f = Fixture::with_data();
    // 0x3002: 10 06 00 -- the string runs through its terminating NUL
    let data = f.create_data(0x3002, Arc::new(TerminatedStringDataType::new(None))).unwrap();
    assert_eq!((data.length(), data.data_type().get_name()), (3, "TerminatedCString".to_string()));
    assert!(f.store.defined_data_at(&f.at(0x3002)).is_some());
}

#[test]
fn created_data_is_found_at_and_within_its_range() {
    let mut f = Fixture::with_data();
    let data = f.create_data(0x3000, pointer32()).unwrap();
    assert_eq!((data.address().clone(), data.length(), data.max_address()), (f.at(0x3000), 4, f.at(0x3003)));
    assert!(data.is_pointer());
    assert_eq!(f.store.defined_data_at(&f.at(0x3000)).map(|d| d.address().clone()), Some(f.at(0x3000)));
    assert!(f.store.defined_data_at(&f.at(0x3001)).is_none());
    assert_eq!(f.store.defined_data_containing(&f.at(0x3003)).map(|d| d.address().clone()), Some(f.at(0x3000)));
    assert!(f.store.defined_data_containing(&f.at(0x3004)).is_none());
    assert_eq!(f.store.num_defined_data(), 1);
    assert_eq!(f.store.num_instructions(), 0);
    assert!(!f.store.is_undefined(&f.at(0x3002), &f.at(0x3002)));
    assert!(f.store.is_undefined(&f.at(0x3004), &f.at(0x3007)));
}

#[test]
fn pointer_data_gets_a_default_data_reference_to_its_value() {
    let mut f = Fixture::with_data();
    let data = f.create_data(0x3000, pointer32()).unwrap();
    let mem = f.memory.read().unwrap();
    assert_eq!(data.pointer_value(&*mem, true), Some(f.at(0x1006)));
    drop(mem);
    let refs = f.store.references().read().unwrap().references_from(&f.at(0x3000));
    assert_eq!(refs.len(), 1);
    use crate::program::model::symbol::Reference;
    assert_eq!((refs[0].to_address(), refs[0].reference_type(), refs[0].source(), refs[0].operand_index()), (f.at(0x1006), RefType::Data, SourceType::Default, 0));
    // a null pointer gets none (Java treats 0 and all f's as an uninitialized pointer value)
    f.create_data(0x3004, pointer32()).unwrap();
    assert!(f.store.references().read().unwrap().references_from(&f.at(0x3004)).is_empty());
    // nor does non-pointer data
    f.create_data(0x3008, dword()).unwrap();
    assert!(f.store.references().read().unwrap().references_from(&f.at(0x3008)).is_empty());
}

/// A pointer-typedef with a component offset (`pointer __((offset(6)))`, what the ELF relocation of a
/// typeinfo's vtable pointer is) is pointer data: `DataDB.isPointer` looks at the base data type,
/// an unsized one takes the address space's pointer size, and the reference it gets is an offset
/// reference (`addOffsetMemReference`): it ends at the pointer's value, and its base address is the
/// start of the object the pointer points `offset` bytes into.
#[test]
fn a_pointer_typedef_with_a_component_offset_is_pointer_data_with_an_offset_reference_to_the_object() {
    use crate::program::model::data::pointer_typedef::PointerTypedef;
    let mut f = Fixture::with_data();
    let typedef: Arc<dyn DataType> = Arc::new(PointerTypedef::new_with_component_offset(None, None, -1, 6).unwrap());
    let data = f.create_data(0x3000, Arc::clone(&typedef)).unwrap();
    assert_eq!(data.data_type().get_name(), "pointer __((offset(0x6)))");
    assert!(data.is_pointer());
    assert_eq!(data.length() as i32, f.at(0x3000).space().pointer_size());
    // the word at 0x3000 is 0x1006: the object starts 6 bytes before
    let refs = f.store.references().read().unwrap().references_from(&f.at(0x3000));
    use crate::program::model::symbol::Reference;
    assert_eq!(refs.len(), 1);
    assert_eq!((refs[0].to_address(), refs[0].reference_type(), refs[0].source()), (f.at(0x1006), RefType::Data, SourceType::Default));
    assert!(refs[0].is_offset_reference());
    assert_eq!((refs[0].offset(), refs[0].base_address()), (Some(6), Some(f.at(0x1000))));
    // a null value gets no reference, with or without an offset
    let plain: Arc<dyn DataType> = Arc::new(PointerTypedef::new(None, None, -1).unwrap());
    f.create_data(0x3004, plain).unwrap();
    assert!(f.store.references().read().unwrap().references_from(&f.at(0x3004)).is_empty());
}

#[test]
fn data_conflicts_with_instructions_and_other_data_with_javas_messages() {
    let mut f = Fixture::with_data();
    f.create(0x1000).unwrap();
    assert_eq!(
        f.create_data(0x0fff + 1, dword()).unwrap_err().message(),
        "Conflicting instruction exists at address ram:0x1000 to ram:0x1001"
    );
    assert_eq!(
        f.create_data(0x1001, dword()).unwrap_err().message(),
        "Conflicting instruction exists at address ram:0x1000 to ram:0x1001"
    );
    f.create_data(0x1002, dword()).unwrap();
    assert_eq!(
        f.create(0x1004).unwrap_err().message(),
        "Conflicting data exists at address ram:0x1002 to ram:0x1005"
    );
    assert_eq!(f.create(0x1002).unwrap_err().message(), "Conflicting data exists at address ram:0x1002 to ram:0x1005");
    assert_eq!(
        f.create_data(0x1003, pointer32()).unwrap_err().message(),
        "Conflicting data exists at address ram:0x1002 to ram:0x1005"
    );
    assert_eq!(
        f.create_data(0x300a, dword()).unwrap_err().message(),
        "Insufficent memory at address ram:0x300a (length: 4 bytes)"
    );
}

#[test]
fn data_reads_as_its_types_mnemonic_and_value_among_the_code_units() {
    let mut f = Fixture::with_data();
    f.create_data(0x3000, pointer32()).unwrap();
    f.create_data(0x3008, dword()).unwrap();
    let units = f.units(0x3001, 0x300b);
    let shown: Vec<(&str, &str, usize)> =
        units.iter().map(|u| (u.mnemonic.as_str(), u.operand_text.as_str(), u.length)).collect();
    assert_eq!(
        shown,
        vec![
            ("addr", "ram:0x1006", 4), // the data containing the range's start
            ("??", "00h", 1),
            ("??", "00h", 1),
            ("??", "00h", 1),
            ("??", "00h", 1),
            ("ddw", "12345678h", 4), // DWordDataType's assembly mnemonic
        ]
    );
    assert!(units[0].is_defined_data() && units[0].kind == CodeUnitKind::Data);
    assert_eq!(units[0].bytes, DATA[..4].to_vec());
    assert_eq!(units[0].operands, vec!["ram:0x1006".to_string()]);
    let mem = f.memory.read().unwrap();
    let only_data: Vec<Address> =
        f.store.data_summaries(&*mem, &f.at(0x3000), &f.at(0x3fff)).map(|u| u.address).collect();
    assert_eq!(only_data, vec![f.at(0x3000), f.at(0x3008)]);
    let mut set = AddressSet::new();
    set.add_range(&f.at(0x3000), &f.at(0x300b));
    let undefined = f.store.undefined_ranges(&*mem, &set);
    assert_eq!(undefined.num_addresses(), 4);
}

#[test]
fn clearing_removes_data_and_its_references() {
    let mut f = Fixture::with_data();
    f.create_data(0x3000, pointer32()).unwrap();
    f.create_data(0x3008, dword()).unwrap();
    f.store.clear_code_units(&f.at(0x3002), &f.at(0x3002));
    assert!(f.store.defined_data_at(&f.at(0x3000)).is_none());
    assert!(f.store.references().read().unwrap().references_from(&f.at(0x3000)).is_empty());
    assert_eq!(f.store.num_defined_data(), 1);
    // the cleared bytes are free again
    f.create(0x1000).unwrap();
    f.create_data(0x3000, pointer32()).unwrap();
}

/// The flow reference of the instruction at `from` (the jump at 0x1004 has exactly one).
fn only_flow_reference(f: &Fixture, from: i64) -> crate::program::database::references::ReferenceRecord {
    let references = f.store.references();
    let refs = references.read().unwrap().flow_references_from(&f.at(from));
    assert_eq!(refs.len(), 1, "{refs:?}");
    refs.into_iter().next().unwrap()
}

#[test]
fn a_flow_override_retypes_the_flow_reference_and_reverting_restores_it() {
    use crate::program::model::symbol::Reference;
    let mut f = Fixture::new();
    f.create(0x1004).unwrap(); // jmp 0x100b
    let id = f.store.instruction_at(&f.at(0x1004)).unwrap();
    let before = only_flow_reference(&f, 0x1004);
    assert_eq!(before.reference_type(), RefType::UnconditionalJump);
    assert!(before.is_primary());
    assert_eq!(before.to_address(), f.at(0x100b));
    let _ = f.store.take_changes();

    let memory = Arc::clone(&f.memory);
    let mem = memory.read().unwrap();
    // CALL: the jump becomes a call
    assert!(f.store.set_flow_override(id, FlowOverride::Call, &*mem));
    assert_eq!(f.store.record(id).flow_override(), FlowOverride::Call);
    let call = only_flow_reference(&f, 0x1004);
    assert_eq!(call.reference_type(), RefType::UnconditionalCall);
    assert!(call.is_primary(), "the retyped reference keeps its primary flag");
    assert_eq!((call.to_address(), call.operand_index(), call.source()), (before.to_address(), before.operand_index(), before.source()));
    let changes = f.store.take_changes();
    assert!(changes.code_added.contains(&f.at(0x1004)), "the instruction is reported to analysis");

    // the same value is a no-op: nothing retyped or reported
    assert!(!f.store.set_flow_override(id, FlowOverride::Call, &*mem));
    assert!(f.store.take_changes().is_empty());

    // CALL_RETURN: the instruction becomes a call terminator (no fall-through), but Java's
    // RefTypeFactory.getDefaultJumpOrCallFlowType maps any non-computed unconditional call flow
    // to UNCONDITIONAL_CALL, so the reference itself stays a call.
    assert!(f.store.set_flow_override(id, FlowOverride::CallReturn, &*mem));
    assert_eq!(only_flow_reference(&f, 0x1004).reference_type(), RefType::UnconditionalCall);

    // reverting restores the jump
    assert!(f.store.set_flow_override(id, FlowOverride::None, &*mem));
    let restored = only_flow_reference(&f, 0x1004);
    assert_eq!(restored.reference_type(), RefType::UnconditionalJump);
    assert!(restored.is_primary());
}

#[test]
fn a_flow_override_leaves_an_unchanged_flow_type_and_other_references_alone() {
    let mut f = Fixture::new();
    f.create(0x1004).unwrap();
    let id = f.store.instruction_at(&f.at(0x1004)).unwrap();
    // a user data reference from the instruction is not a flow reference
    f.store
        .references()
        .write()
        .unwrap()
        .add_memory_reference(f.at(0x1004), f.at(0x1000), RefType::Data, SourceType::UserDefined, 1)
        .unwrap();
    let memory = Arc::clone(&f.memory);
    let mem = memory.read().unwrap();
    // BRANCH on a jump changes nothing about its flow type
    assert!(f.store.set_flow_override(id, FlowOverride::Branch, &*mem));
    assert_eq!(only_flow_reference(&f, 0x1004).reference_type(), RefType::UnconditionalJump);
    let refs = f.store.references().read().unwrap().references_from(&f.at(0x1004));
    assert!(refs.iter().any(|r| r.reference_type() == RefType::Data && r.to_address() == f.at(0x1000)));
}

/// A reversed range is an empty address set in Java, not an error; `BTreeMap::range` panics on it. The
/// `DemangledAddressTable` of `classes-O0` asks for `[0x40a0b8, 0x40a0b6]` (length -1 of a table that is
/// not measured), which used to panic inside the GNU demangler analyzer (reported as a failure near `risky`).
#[test]
fn a_reversed_address_range_holds_nothing_instead_of_panicking() {
    let mut f = Fixture::with_data();
    f.create_data(0x3000, pointer32()).unwrap();
    assert_eq!(f.store.defined_data_in(&f.at(0x3000), &f.at(0x3000)).count(), 1);
    assert_eq!(f.store.defined_data_in(&f.at(0x3004), &f.at(0x3002)).count(), 0);
    assert_eq!(f.store.defined_data_in(&f.at(0x3000), &f.at(0x2fff)).count(), 0);
    assert!(f.store.is_undefined(&f.at(0x3008), &f.at(0x3006)));
}

// ---- settings follow the data; references of arrays and nested structures ----

/// Six words at 0x4000: pointers to 0x1000, 0x1006, none, 0x2000, then 7 (not an address in
/// memory), then a pointer to 0x1002.
const POINTERS: [u8; 24] = [
    0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x07,
    0x00, 0x00, 0x10, 0x02,
];

impl Fixture {
    fn with_pointers() -> Self {
        let f = Fixture::new();
        f.memory
            .write()
            .unwrap()
            .create_initialized_block("ptrs", &f.at(0x4000), Some(&mut &POINTERS[..]), POINTERS.len() as i64, None, false)
            .unwrap();
        f
    }

    /// Where the references from `offset` go (sorted).
    fn data_refs_from(&self, offset: i64) -> Vec<Address> {
        use crate::program::model::symbol::Reference;
        let mut to: Vec<Address> =
            self.store.references().read().unwrap().references_from(&self.at(offset)).iter().map(|r| r.to_address()).collect();
        to.sort();
        to
    }
}

#[test]
fn mutability_is_a_setting_of_the_data_and_goes_when_the_data_is_cleared() {
    use crate::program::model::data::mutability_settings_definition::CONSTANT;
    let mut f = Fixture::with_data();
    // nothing to hold the setting where no data is defined
    assert!(!f.store.set_data_mutability(&f.at(0x3000), CONSTANT));
    f.create_data(0x3000, pointer32()).unwrap();
    assert_eq!(f.store.data_mutability(&f.at(0x3000)), None);
    assert!(f.store.set_data_mutability(&f.at(0x3000), CONSTANT));
    assert_eq!(f.store.data_mutability(&f.at(0x3000)), Some(CONSTANT));
    // clearing any byte of the data clears its settings with it, and the data created again has none
    f.store.clear_code_units(&f.at(0x3002), &f.at(0x3002));
    assert_eq!(f.store.data_mutability(&f.at(0x3000)), None);
    f.create_data(0x3000, pointer32()).unwrap();
    assert_eq!(f.store.data_mutability(&f.at(0x3000)), None);
    // undefined data created over loses its settings too
    f.store.clear_code_units(&f.at(0x3000), &f.at(0x3003));
    let undefined4: Arc<dyn DataType> = Arc::new(crate::program::model::data::undefined4_data_type::Undefined4DataType::new(None));
    f.create_data(0x3000, undefined4).unwrap();
    assert!(f.store.set_data_mutability(&f.at(0x3000), CONSTANT));
    let memory = Arc::clone(&f.memory);
    let mem = memory.read().unwrap();
    f.store.create_data_clearing_undefined(&*mem, f.at(0x3000), dword(), -1).unwrap();
    assert_eq!(f.store.data_mutability(&f.at(0x3000)), None);
    // a neighbour keeps its setting when only the first data is cleared
    f.store.create_data(&*mem, f.at(0x3004), dword(), -1).unwrap();
    assert!(f.store.set_data_mutability(&f.at(0x3004), CONSTANT));
    f.store.clear_code_units(&f.at(0x3000), &f.at(0x3003));
    assert_eq!(f.store.data_mutability(&f.at(0x3004)), Some(CONSTANT));
}

/// `addDataReferences` of an array of pointers: a reference from each element that has a value
/// (not 0, not off memory), as for a pointer.
#[test]
fn an_array_of_pointers_gets_a_data_reference_from_each_element() {
    use crate::program::model::data::array_data_type::ArrayDataType;
    let mut f = Fixture::with_pointers();
    let array: Arc<dyn DataType> = Arc::new(ArrayDataType::new(pointer32(), 4).unwrap());
    let memory = Arc::clone(&f.memory);
    let mem = memory.read().unwrap();
    f.store.create_data(&*mem, f.at(0x4000), array, -1).unwrap();
    assert_eq!(f.data_refs_from(0x4000), vec![f.at(0x1000)]);
    assert_eq!(f.data_refs_from(0x4004), vec![f.at(0x1006)]);
    assert!(f.data_refs_from(0x4008).is_empty());
    assert_eq!(f.data_refs_from(0x400c), vec![f.at(0x2000)]);
}

/// An array of dwords holds no address: no references.
#[test]
fn an_array_of_integers_gets_no_references() {
    use crate::program::model::data::array_data_type::ArrayDataType;
    let mut f = Fixture::with_pointers();
    let array: Arc<dyn DataType> = Arc::new(ArrayDataType::new(dword(), 4).unwrap());
    let memory = Arc::clone(&f.memory);
    let mem = memory.read().unwrap();
    f.store.create_data(&*mem, f.at(0x4000), array, -1).unwrap();
    assert!(f.store.references().read().unwrap().is_empty());
}

/// A structure holding an array of structures, a typedef of a structure, and a pointer typedef
/// with a component offset, each walked to its pointers.
#[test]
fn nested_structures_arrays_and_pointer_typedefs_get_references_from_their_pointer_components() {
    use crate::program::model::data::array_data_type::ArrayDataType;
    use crate::program::model::data::composite::Composite;
    use crate::program::model::data::pointer_typedef::PointerTypedef;
    use crate::program::model::data::structure_data_type::StructureDataType;
    use crate::program::model::data::typedef_data_type::TypedefDataType;
    use crate::program::model::symbol::Reference;
    let mut f = Fixture::with_pointers();
    // struct PAIR { dword tag; pointer p; }, 8 bytes
    let mut pair = StructureDataType::new("PAIR", 0);
    pair.add_with_name(Box::new(crate::program::model::data::dword_data_type::DWordDataType::new(None)), Some("tag".into()), None).unwrap();
    pair.add_with_name(Box::new(crate::program::model::data::pointer_data_type::PointerDataType::new_with(None::<Arc<dyn DataType>>, 4, None).unwrap()), Some("p".into()), None).unwrap();
    let pair: Arc<dyn DataType> = Arc::new(pair);
    // struct OUTER { PAIR pairs[2]; pointer __((offset(2))) tail; }
    let mut outer = StructureDataType::new("OUTER", 0);
    outer.add_with_name(Box::new(ArrayDataType::new(Arc::clone(&pair), 2).unwrap()), Some("pairs".into()), None).unwrap();
    outer
        .add_with_name(Box::new(PointerTypedef::new_with_component_offset(None, None, 4, 2).unwrap()), Some("tail".into()), None)
        .unwrap();
    let outer: Arc<dyn DataType> = Arc::new(outer);
    let memory = Arc::clone(&f.memory);
    let mem = memory.read().unwrap();
    // 0x4000 pairs[0] = (tag 0x1000, p 0x1006), 0x4008 pairs[1] = (tag 0, p 0x2000),
    // 0x4010 tail = 7 (an address of the loaded space, in memory or not: `isLoadedMemoryAddress`)
    f.store.create_data(&*mem, f.at(0x4000), Arc::clone(&outer), -1).unwrap();
    // the dword tags are not addresses; the pointers inside the array elements are
    assert!(f.data_refs_from(0x4000).is_empty());
    assert_eq!(f.data_refs_from(0x4004), vec![f.at(0x1006)]);
    assert_eq!(f.data_refs_from(0x400c), vec![f.at(0x2000)]);
    assert_eq!(f.data_refs_from(0x4010), vec![f.at(7)]);
    // a typedef of a structure is walked as the structure is
    f.store.clear_code_units(&f.at(0x4000), &f.at(0x4017));
    assert!(f.store.references().read().unwrap().is_empty());
    let alias: Arc<dyn DataType> = Arc::new(TypedefDataType::new_in_root("PAIR_T", Arc::clone(&pair)).unwrap());
    f.store.create_data(&*mem, f.at(0x4000), alias, -1).unwrap();
    assert_eq!(f.data_refs_from(0x4004), vec![f.at(0x1006)]);
    // an offset pointer inside a structure is an offset reference to the value: 0x4014 holds
    // 0x1002, an object starting at 0x1000
    let mut holder = StructureDataType::new("HOLDER", 0);
    holder
        .add_with_name(Box::new(PointerTypedef::new_with_component_offset(None, None, 4, 2).unwrap()), Some("tail".into()), None)
        .unwrap();
    f.store.create_data(&*mem, f.at(0x4014), Arc::new(holder), -1).unwrap();
    let refs = f.store.references().read().unwrap().references_from(&f.at(0x4014));
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].to_address(), f.at(0x1002));
    assert_eq!((refs[0].offset(), refs[0].base_address()), (Some(2), Some(f.at(0x1000))));
}

/// `CodeManager.addDataReferences` walks the components of a `DynamicDataType` ("assume it could produce an
/// Address component"): the exception handler of a PE x86-64 `UNWIND_INFO` is an image-base offset component,
/// so the data has a reference from the component to the handler.
#[test]
fn a_dynamic_types_address_component_gets_a_data_reference() {
    use crate::format::pe::pex64_unwind_info_data_type::PEx64UnwindInfoDataType;
    let mut f = Fixture::with_pointers();
    f.store.set_image_base_handle(Arc::new(RwLock::new(f.at(0x1000))));
    // version 1 with UNW_FLAG_EHANDLER, no prolog, no unwind codes; handler = image base + 4
    let unwind_info = [0x09u8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04]; // the toy language is big-endian
    f.memory
        .write()
        .unwrap()
        .create_initialized_block("xdata", &f.at(0x5000), Some(&mut &unwind_info[..]), unwind_info.len() as i64, None, false)
        .unwrap();
    let data_type: Arc<dyn DataType> = Arc::new(PEx64UnwindInfoDataType::instance());
    let memory = Arc::clone(&f.memory);
    let mem = memory.read().unwrap();
    f.store.create_data(&*mem, f.at(0x5000), data_type, -1).unwrap();
    assert!(f.data_refs_from(0x5000).is_empty());
    assert_eq!(f.data_refs_from(0x5004), vec![f.at(0x1004)]);
}

#[test]
fn setting_the_fall_through_removes_redirects_and_restores_it() {
    use crate::program::model::listing::instruction_record::FallThroughOverride;
    use crate::program::model::symbol::Reference;
    let mut f = Fixture::new();
    f.create(0x1000).unwrap();
    let id = f.store.instruction_at(&f.at(0x1000)).unwrap();
    let memory = Arc::clone(&f.memory);
    let mem = memory.read().unwrap();
    let default = f.store.to_instruction(id, &*mem, None, SleighLanguage::get_address_factory(&f.language)).unwrap().get_fall_through();
    assert_eq!(default, Some(f.at(0x1002)));
    let _ = f.store.take_changes();

    // null: the instruction no longer falls through (no reference is added) and it is reported to analysis
    assert!(f.store.set_fall_through(id, None, &*mem));
    assert_eq!(f.store.record(id).fall_through_override(), Some(&FallThroughOverride::Removed));
    let removed = f.store.to_instruction(id, &*mem, None, SleighLanguage::get_address_factory(&f.language)).unwrap();
    assert_eq!(removed.get_fall_through(), None);
    assert!(f.store.take_changes().code_added.contains(&f.at(0x1000)));
    assert!(!f.store.set_fall_through(id, None, &*mem), "the same value changes nothing");

    // another address: a FALL_THROUGH reference from the instruction
    assert!(f.store.set_fall_through(id, Some(f.at(0x100b)), &*mem));
    assert_eq!(f.store.record(id).fall_through_override(), Some(&FallThroughOverride::Target(f.at(0x100b))));
    let references = f.store.references();
    let fall_through_refs: Vec<_> = references
        .read()
        .unwrap()
        .references_from(&f.at(0x1000))
        .into_iter()
        .filter(|r| r.reference_type() == RefType::FallThrough)
        .collect();
    assert_eq!(fall_through_refs.len(), 1);
    assert_eq!(fall_through_refs[0].to_address(), f.at(0x100b));

    // the default address: the override and the reference go
    assert!(f.store.set_fall_through(id, default, &*mem));
    assert_eq!(f.store.record(id).fall_through_override(), None);
    assert!(references.read().unwrap().references_from(&f.at(0x1000)).iter().all(|r| r.reference_type() != RefType::FallThrough));
}
