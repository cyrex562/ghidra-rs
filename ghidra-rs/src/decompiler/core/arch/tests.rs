//! Tests of the program seam and the architecture built over it.
//!
//! The tests that need a compiled language use the installed Ghidra distribution and skip (with
//! a message) without one. The fixture-wide comparison against the p-code of every instruction
//! of the PE and ARM test binaries lives in `ghidra-ui-model`, whose importers build those
//! programs.

use std::sync::Arc;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::address::{Address, RangeList, VarnodeData};
use crate::decompiler::core::arch::{
    encode_translator, Architecture, DecompilerProgram, InstrPcode, InstrPcodeError, MappedSymbol, NamespaceNode,
    ProgramDbDecompilerProgram, ProgramFunction, SymbolQuery, UniqueLayout,
};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::global_context::TrackedSet;
use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::load_image::{DataUnavailError, LoadImage};
use crate::decompiler::core::space::{SpaceId, SpaceKind, SpaceType};
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::database::ProgramDB;
use crate::program::model::address::Address as ModelAddress;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::lang::{Language, LanguageID};
use crate::program::model::listing::ProgramContext;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::PackedEncode;
use crate::program::util::default_language_service::DefaultLanguageService;

fn program_for(test: &str, language: &str) -> Option<ProgramDB> {
    let dist = require_ghidra_distribution(test)?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let lang = service.get_sleigh_language(&LanguageID::new(language).unwrap()).ok()?;
    Some(ProgramDB::new("t".into(), lang).unwrap())
}

/// Put `bytes` in an initialized block at `at` (in the default space).
fn add_block(program: &ProgramDB, name: &str, at: i64, bytes: &[u8]) {
    let space = Language::get_default_space(&**program.get_language());
    let memory = program.get_memory();
    let mut memory = memory.write().unwrap();
    memory
        .create_initialized_block(name, &ModelAddress::new(space, at), Some(&mut &bytes[..]), bytes.len() as i64, None, false)
        .unwrap();
}

fn describe(arch: &Architecture<'_>) -> Vec<String> {
    arch.spaces()
        .spaces()
        .map(|s| {
            format!(
                "{}:{} {:?} size={} word={} be={} delay={}",
                s.index().0,
                s.name(),
                s.space_type(),
                s.addr_size(),
                s.word_size(),
                s.is_big_endian(),
                s.delay()
            )
        })
        .collect()
}

// ------------------------------------------------------------------------------------------
// A toy program: exercises the Architecture without a compiled language
// ------------------------------------------------------------------------------------------

/// A 32-bit big-endian machine with `ram`, `register` and `unique`, and canned specs.
pub(super) struct Toy {
    pub(super) uniq_base: u64,
    pub(super) cspec_extra: fn(&mut PackedEncode<Vec<u8>>),
    /// The `<processor_spec>` children, if the toy has a processor specification.
    pub(super) pspec_extra: Option<fn(&mut PackedEncode<Vec<u8>>)>,
    /// The user-defined op names, by index.
    pub(super) userops: &'static [&'static str],
    /// The p-code of an injection payload.
    pub(super) injects: fn(&str, InjectKind, &InjectContext) -> CoreResult<Vec<PcodeOpRaw>>,
    pub(super) registers: Vec<(&'static str, VarnodeData)>,
    pub(super) memory: Vec<u8>,
}

pub(super) const RAM: SpaceId = SpaceId(3);
pub(super) const REG: SpaceId = SpaceId(4);
pub(super) const UNIQ: SpaceId = SpaceId(2);

fn no_extra(_: &mut PackedEncode<Vec<u8>>) {}

fn no_injects(name: &str, _kind: InjectKind, _context: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
    Err(crate::decompiler::core::error::CoreError::low(format!("Could not retrieve injection: {name}")))
}

pub(super) fn toy(uniq_base: u64) -> Toy {
    Toy {
        uniq_base,
        cspec_extra: no_extra,
        pspec_extra: None,
        userops: &[],
        injects: no_injects,
        registers: vec![("sp", VarnodeData::new(REG, 0x20, 4)), ("r0", VarnodeData::new(REG, 0, 4))],
        memory: (0..64u8).collect(),
    }
}

fn space_element(e: &mut PackedEncode<Vec<u8>>, tag: ElementId, name: &str, index: i64, size: i64, delay: i64) {
    e.open_element(tag).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.write_signed_integer(ATTRIB_INDEX, index).unwrap();
    e.write_signed_integer(ATTRIB_SIZE, size).unwrap();
    e.write_bool(ATTRIB_BIGENDIAN, true).unwrap();
    e.write_signed_integer(ATTRIB_DELAY, delay).unwrap();
    e.write_bool(ATTRIB_PHYSICAL, true).unwrap();
    e.close_element(tag).unwrap();
}

impl RegisterLookup for Toy {
    fn get_register(&self, name: &str) -> Option<VarnodeData> {
        self.registers.iter().find(|r| r.0 == name).map(|r| r.1)
    }
    fn get_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        self.registers
            .iter()
            .find(|(_, v)| v.space == space && v.offset <= offset && offset + size as u64 <= v.offset + v.size as u64)
            .map(|r| r.0.to_string())
    }
    fn get_exact_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        self.registers
            .iter()
            .find(|(_, v)| v.space == space && v.offset == offset && v.size as i32 == size)
            .map(|r| r.0.to_string())
    }
}

impl DecompilerProgram for Toy {
    fn translator_spec(&self) -> CoreResult<Vec<u8>> {
        let mut e = PackedEncode::new(Vec::new());
        e.open_element(ELEM_SLEIGH)?;
        e.write_bool(ATTRIB_BIGENDIAN, true)?;
        e.write_unsigned_integer(ATTRIB_UNIQBASE, self.uniq_base)?;
        e.open_element(ELEM_SPACES)?;
        e.write_string(ATTRIB_DEFAULTSPACE, "ram")?;
        e.open_element(ELEM_SPACE_OTHER)?;
        e.write_string(ATTRIB_NAME, "OTHER")?;
        e.write_signed_integer(ATTRIB_INDEX, 1)?;
        e.write_signed_integer(ATTRIB_SIZE, 8)?;
        e.close_element(ELEM_SPACE_OTHER)?;
        space_element(&mut e, ELEM_SPACE_UNIQUE, "unique", UNIQ.0 as i64, 4, 0);
        space_element(&mut e, ELEM_SPACE, "ram", RAM.0 as i64, 4, 1);
        space_element(&mut e, ELEM_SPACE, "register", REG.0 as i64, 4, 0);
        e.close_element(ELEM_SPACES)?;
        e.close_element(ELEM_SLEIGH)?;
        Ok(e.into_inner())
    }

    fn compiler_spec(&self) -> CoreResult<Vec<u8>> {
        let mut e = PackedEncode::new(Vec::new());
        e.open_element(ELEM_COMPILER_SPEC)?;
        (self.cspec_extra)(&mut e);
        e.close_element(ELEM_COMPILER_SPEC)?;
        Ok(e.into_inner())
    }

    fn processor_spec(&self) -> CoreResult<Vec<u8>> {
        let Some(extra) = self.pspec_extra else { return Ok(Vec::new()) };
        let mut e = PackedEncode::new(Vec::new());
        e.open_element(ELEM_PROCESSOR_SPEC)?;
        extra(&mut e);
        e.close_element(ELEM_PROCESSOR_SPEC)?;
        Ok(e.into_inner())
    }

    fn inject_pcode(&self, name: &str, kind: InjectKind, context: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
        (self.injects)(name, kind, context)
    }

    fn default_data_space(&self) -> CoreResult<SpaceId> {
        Ok(RAM)
    }

    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
        let start = addr.offset as usize;
        if addr.space != RAM || start + buf.len() > self.memory.len() {
            return Err(DataUnavailError("outside the toy image".into()));
        }
        buf.copy_from_slice(&self.memory[start..start + buf.len()]);
        Ok(())
    }

    fn instruction_pcode(&self, addr: &Address) -> Result<InstrPcode, InstrPcodeError> {
        Err(InstrPcodeError::BadData(format!("{addr:?}")))
    }

    fn tracked_registers(&self, _addr: &Address) -> TrackedSet {
        TrackedSet::new()
    }

    fn context_value(&self, _name: &str, _addr: &Address) -> Option<u64> {
        None
    }

    fn user_op_name(&self, index: i32) -> Option<String> {
        usize::try_from(index).ok().and_then(|i| self.userops.get(i)).map(|n| n.to_string())
    }

    // the toy machine has no symbols at all
    fn mapped_symbols(&self, _addr: &Address) -> CoreResult<Option<SymbolQuery>> {
        Ok(None)
    }

    fn external_ref(&self, _addr: &Address) -> CoreResult<Option<MappedSymbol>> {
        Ok(None)
    }

    fn code_label(&self, _addr: &Address, _current_function: Option<&Address>) -> Option<String> {
        None
    }

    fn namespace_path(&self, _id: u64) -> Option<Vec<NamespaceNode>> {
        None
    }

    fn is_name_used(&self, _name: &str, _start_id: u64, _stop_id: u64) -> bool {
        false
    }

    fn function_at(&self, _addr: &Address) -> Option<ProgramFunction> {
        None
    }
}

fn range_element(e: &mut PackedEncode<Vec<u8>>, space: SpaceId, first: u64, last: u64) {
    e.open_element(ELEM_RANGE).unwrap();
    e.write_space_indexed(ATTRIB_SPACE, space.0 as i32, "").unwrap();
    e.write_unsigned_integer(ATTRIB_FIRST, first).unwrap();
    e.write_unsigned_integer(ATTRIB_LAST, last).unwrap();
    e.close_element(ELEM_RANGE).unwrap();
}

fn toy_cspec(e: &mut PackedEncode<Vec<u8>>) {
    e.open_element(ELEM_STACKPOINTER).unwrap();
    e.write_string(ATTRIB_REGISTER, "sp").unwrap();
    e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
    e.write_string(ATTRIB_GROWTH, "positive").unwrap();
    e.write_bool(ATTRIB_REVERSEJUSTIFY, true).unwrap();
    e.close_element(ELEM_STACKPOINTER).unwrap();
    // an element this task skips
    e.open_element(ELEM_DEFAULT_PROTO).unwrap();
    e.close_element(ELEM_DEFAULT_PROTO).unwrap();
    e.open_element(ELEM_READONLY).unwrap();
    range_element(e, RAM, 0x100, 0x1ff);
    e.close_element(ELEM_READONLY).unwrap();
    e.open_element(ELEM_GLOBAL).unwrap();
    range_element(e, RAM, 0, 0xffff);
    range_element(e, REG, 0, 0xff);
    e.close_element(ELEM_GLOBAL).unwrap();
    e.open_element(ELEM_NOHIGHPTR).unwrap();
    range_element(e, REG, 0x40, 0x7f);
    e.close_element(ELEM_NOHIGHPTR).unwrap();
    e.open_element(ELEM_DEADCODEDELAY).unwrap();
    e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
    e.write_signed_integer(ATTRIB_DELAY, 3).unwrap();
    e.close_element(ELEM_DEADCODEDELAY).unwrap();
}

#[test]
fn toy_architecture_decodes_spaces_and_the_stack_pointer() {
    let mut program = toy(0x100);
    program.cspec_extra = toy_cspec;
    let arch = Architecture::from_program(&program).unwrap();

    assert_eq!(arch.arch_id(), "ghidra");
    assert!(arch.is_big_endian());
    assert_eq!(arch.unique_base(), 0x100);
    assert_eq!(arch.unique_start(UniqueLayout::RuntimeReturnLocation), 0x180);
    assert_eq!(arch.unique_start(UniqueLayout::Inject), 0x300);
    assert_eq!(arch.unique_start(UniqueLayout::Analysis), 0x1000_0000);
    assert_eq!(arch.default_code_space(), RAM);
    assert_eq!(arch.default_data_space(), RAM);
    assert_eq!(arch.pointer_size(), 4);

    let m = arch.spaces();
    assert_eq!(m.space(SpaceId::CONSTANT).name(), "const");
    assert_eq!(m.space(SpaceId::OTHER).name(), "OTHER");
    assert_eq!(m.unique_space(), Some(UNIQ));
    // the decompiler's own spaces follow the program's, in this order, then the stack
    assert_eq!(m.fspec_space(), Some(SpaceId(5)));
    assert_eq!(m.iop_space(), Some(SpaceId(6)));
    assert_eq!(m.join_space(), Some(SpaceId(7)));
    let stack = arch.stack_space().expect("stack space");
    assert_eq!(stack, SpaceId(8));
    assert!(arch.is_stack_space(stack));
    let s = m.space(stack);
    assert_eq!(s.name(), "stack");
    assert_eq!(s.space_type(), SpaceType::SpaceBase);
    assert_eq!(s.contain(), Some(RAM));
    assert_eq!(s.addr_size(), 4);
    assert_eq!(s.delay(), 1); // the register space's delay (0) + 1
    assert!(s.is_big_endian() && s.is_reverse_justified() && s.is_formal_stack_space());
    assert!(!s.stack_grows_negative());
    assert_eq!(*s.spacebase(0).unwrap(), VarnodeData::new(REG, 0x20, 4));

    assert_eq!(m.space(RAM).deadcode_delay(), 3);
    assert_eq!(arch.readonly_ranges().iter().count(), 1);
    assert!(arch.readonly_ranges().in_range(&Address::new(RAM, 0x150), 1));
    assert!(arch.no_high_ptr().in_range(&Address::new(REG, 0x50), 1));
    assert_eq!(arch.global_ranges().iter().count(), 2);
    // <global> names ram and register. 12.2 asks the space whether pointers can exist into it
    // (`noHighPtrPossible`), and a space that was decoded, as these were, carries no such flag:
    // the register space is no longer left out for its delay
    assert_eq!(arch.infer_ptr_spaces(), &[RAM, REG]);
}

#[test]
fn toy_architecture_without_a_stack_pointer_has_no_stack_space() {
    let program = toy(0);
    let arch = Architecture::from_program(&program).unwrap();
    assert!(arch.stack_space().is_none());
    assert_eq!(arch.infer_ptr_spaces(), &[RAM]);
    assert!(matches!(arch.spaces().space(SpaceId(5)).kind(), SpaceKind::Fspec));
}

#[test]
fn the_unique_base_must_stay_below_the_analysis_range() {
    let just_below = toy(UniqueLayout::Analysis.offset() - 1);
    assert!(Architecture::from_program(&just_below).is_ok());
    let at_limit = toy(UniqueLayout::Analysis.offset());
    let err = Architecture::from_program(&at_limit).err().expect("collision").to_string();
    assert!(err.contains("reserved for decompiler analysis"), "{err}");
}

#[test]
fn an_unknown_stack_pointer_register_is_an_error() {
    let mut program = toy(0);
    program.cspec_extra = |e| {
        e.open_element(ELEM_STACKPOINTER).unwrap();
        e.write_string(ATTRIB_REGISTER, "nosuchreg").unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.close_element(ELEM_STACKPOINTER).unwrap();
    };
    let err = Architecture::from_program(&program).err().expect("no such register").to_string();
    assert!(err.contains("nosuchreg"), "{err}");
}

fn prefer_split(e: &mut PackedEncode<Vec<u8>>, style: &str, registers: &[&str]) {
    e.open_element(ELEM_PREFERSPLIT).unwrap();
    e.write_string(ATTRIB_STYLE, style).unwrap();
    for r in registers {
        e.open_element(ELEM_REGISTER).unwrap();
        e.write_string(ATTRIB_NAME, r).unwrap();
        e.close_element(ELEM_REGISTER).unwrap();
    }
    e.close_element(ELEM_PREFERSPLIT).unwrap();
}

#[test]
fn prefersplit_records_are_decoded_and_sorted_for_the_split_manager() {
    let mut program = toy(0);
    program.registers.push(("d0", VarnodeData::new(REG, 0x40, 8)));
    program.registers.push(("d1", VarnodeData::new(REG, 0x48, 8)));
    program.cspec_extra = |e| prefer_split(e, "inhalf", &["r0", "d1", "d0"]);
    let arch = Architecture::from_program(&program).unwrap();
    // `PreferSplitRecord::operator<`: bigger sizes first, then by offset
    let records: Vec<_> = arch.split_records().iter().map(|r| (r.storage.offset, r.storage.size, r.splitoffset)).collect();
    assert_eq!(records, [(0x40, 8, 4), (0x48, 8, 4), (0, 4, 2)]);
    assert!(arch.split_records().iter().all(|r| r.storage.space == REG));
}

#[test]
fn a_prefersplit_style_other_than_inhalf_is_an_error() {
    let mut program = toy(0);
    program.cspec_extra = |e| prefer_split(e, "inthirds", &["r0"]);
    let err = Architecture::from_program(&program).err().expect("bad style").to_string();
    assert!(err.contains("Unknown prefersplit style: inthirds"), "{err}");

    let mut program = toy(0);
    program.cspec_extra = |e| prefer_split(e, "inhalf", &["nosuchreg"]);
    let err = Architecture::from_program(&program).err().expect("no such register").to_string();
    assert!(err.contains("nosuchreg"), "{err}");
}

#[test]
fn an_architecture_without_prefersplit_has_no_records() {
    let program = toy(0);
    assert!(Architecture::from_program(&program).unwrap().split_records().is_empty());
}

#[test]
fn toy_load_image_reads_through_the_program() {
    let program = toy(0);
    let arch = Architecture::from_program(&program).unwrap();
    let mut buf = [0u8; 4];
    arch.loader().load_fill(&mut buf, &Address::new(RAM, 8)).unwrap();
    assert_eq!(buf, [8, 9, 10, 11]);
    assert_eq!(arch.loader().arch_type(), "ghidra");
    assert_eq!(arch.loader().file_name(), "ghidra_progam");
    assert!(arch.loader().load_fill(&mut buf, &Address::new(RAM, 62)).is_err());
    let mut ro = RangeList::new();
    arch.loader().get_readonly(&mut ro);
    assert!(ro.is_empty());
    // the default op behaviours and float formats are the C++ defaults
    assert!(arch.behavior(OpCode::CpuiIntAdd).is_some());
    assert!(arch.float_formats().get(8).is_some());
}

#[test]
fn the_architecture_builds_the_op_code_information() {
    use crate::decompiler::core::types::{TypeEnvironment, TypeFactory};
    let program = toy(0);
    let arch = Architecture::from_program(&program).unwrap();
    let mut types = TypeFactory::new(TypeEnvironment::from_spaces(arch.spaces()).unwrap());
    types.setup_sizes();
    let table = arch.build_type_ops(&types);
    assert_eq!(table.get(OpCode::CpuiIntAdd).unwrap().name(), "+");
    assert!(table.get(OpCode::CpuiUnused1).is_none());
    // the behaviors of the table are the ones the architecture holds: floats use its formats
    let (two, three) = (2.0f32.to_bits() as u64, 3.0f32.to_bits() as u64);
    let sum = table.get(OpCode::CpuiFloatAdd).unwrap().evaluate_binary(4, 4, two, three).unwrap();
    assert_eq!(f32::from_bits(sum as u32), 5.0);
    let arch_sum = arch.behavior(OpCode::CpuiFloatAdd).unwrap().evaluate_binary(4, 4, two, three).unwrap();
    assert_eq!(sum, arch_sum);
}

// ------------------------------------------------------------------------------------------
// ProgramDB, x86-64
// ------------------------------------------------------------------------------------------

#[test]
fn x86_64_space_table_and_stack_spacebase() {
    let Some(program) = program_for("x86_64_space_table_and_stack_spacebase", "x86:LE:64:default") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let table = describe(&arch);
    eprintln!("x86-64 spaces:\n{}", table.join("\n"));

    let m = arch.spaces();
    assert!(!arch.is_big_endian());
    assert_eq!(arch.unique_base(), program.get_language().get_unique_base());
    assert!(arch.unique_base() < UniqueLayout::Analysis.offset());
    assert_eq!(arch.pointer_size(), 8);

    let ram = m.space_by_name("ram").expect("ram");
    let register = m.space_by_name("register").expect("register");
    let unique = m.unique_space().expect("unique");
    assert_eq!(arch.default_code_space(), ram);
    assert_eq!(arch.default_data_space(), ram);
    let r = m.space(ram);
    assert_eq!((r.addr_size(), r.word_size(), r.is_big_endian(), r.delay()), (8, 1, false, 1));
    assert!(r.has_physical() && r.is_heritaged());
    let g = m.space(register);
    assert_eq!((g.addr_size(), g.delay(), g.space_type()), (4, 0, SpaceType::Processor));
    assert_eq!(m.space(unique).addr_size(), 4);
    assert_eq!(m.space(SpaceId::CONSTANT).name(), "const");
    assert_eq!(m.space(SpaceId::OTHER).name(), "OTHER");

    // the decompiler-made spaces are numbered after the program's
    let highest_program_space = [ram, register, unique, SpaceId::OTHER].iter().map(|s| s.0).max().unwrap();
    assert_eq!(m.fspec_space().unwrap().0, highest_program_space + 1);
    assert_eq!(m.iop_space().unwrap().0, highest_program_space + 2);
    assert_eq!(m.join_space().unwrap().0, highest_program_space + 3);

    // stack: spacebase of RSP in ram, growing down
    let stack = arch.stack_space().expect("stack");
    assert_eq!(stack.0, highest_program_space + 4);
    let s = m.space(stack);
    assert_eq!(s.contain(), Some(ram));
    assert_eq!(s.addr_size(), 8);
    assert_eq!(s.delay(), 1);
    assert!(s.stack_grows_negative() && s.is_formal_stack_space() && !s.is_reverse_justified());
    let rsp = decomp.get_register("RSP").expect("RSP");
    assert_eq!((rsp.space, rsp.size), (register, 8));
    assert_eq!(*s.spacebase(0).unwrap(), rsp);

    assert_eq!(arch.infer_ptr_spaces()[0], ram);
    // the registers resolve both ways
    assert_eq!(decomp.get_register_name(register, rsp.offset, 8).as_deref(), Some("RSP"));
    assert_eq!(decomp.get_exact_register_name(register, rsp.offset, 8).as_deref(), Some("RSP"));
    // ESP is the low half of RSP and has its own name; no register is 3 bytes wide
    assert_eq!(decomp.get_exact_register_name(register, rsp.offset, 4).as_deref(), Some("ESP"));
    assert_eq!(decomp.get_register_name(register, rsp.offset, 4).as_deref(), Some("ESP"));
    assert_eq!(decomp.get_exact_register_name(register, rsp.offset, 3), None);
    assert!(decomp.get_register("NOT_A_REGISTER").is_none());
    assert_eq!(decomp.get_register_name(ram, 0x1000, 1), None);
    assert!(decomp.user_op_name(0).is_some());
    assert!(decomp.user_op_name(100_000).is_none());
}

#[test]
fn x86_64_translator_spec_matches_the_java_encoding() {
    let Some(program) = program_for("x86_64_translator_spec_matches_the_java_encoding", "x86:LE:64:default") else { return };
    let language = Arc::clone(program.get_language());
    // encoding twice gives the same bytes; the spec is what ProgramDB's own factory lists
    let mut a = PackedEncode::new(Vec::new());
    encode_translator(&language, &*SleighLanguage::get_address_factory(&language), language.get_unique_base(), &mut a).unwrap();
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    assert_eq!(decomp.translator_spec().unwrap(), a.into_inner());
}

#[test]
fn x86_64_instruction_pcode_of_a_prologue() {
    let Some(program) = program_for("x86_64_instruction_pcode_of_a_prologue", "x86:LE:64:default") else { return };
    // push rbp; mov rbp,rsp; pop rbp; ret
    add_block(&program, ".text", 0x1000, &[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3]);
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let ram = arch.default_code_space();
    let register = arch.spaces().space_by_name("register").unwrap();

    let push = arch.instruction_pcode(&Address::new(ram, 0x1000)).unwrap();
    assert_eq!(push.length, 1);
    let codes: Vec<OpCode> = push.ops.iter().map(|o| o.opcode()).collect();
    assert_eq!(codes, [OpCode::CpuiCopy, OpCode::CpuiIntSub, OpCode::CpuiStore]);
    for (i, op) in push.ops.iter().enumerate() {
        assert_eq!(op.addr(), Address::new(ram, 0x1000));
        assert_eq!(op.seq_num().time(), i as u32);
    }
    // STORE's first operand is a constant naming the ram space by its decompiler index
    let store = &push.ops[2];
    assert_eq!(*store.input(0), VarnodeData::new(SpaceId::CONSTANT, ram.0 as u64, 8));
    assert_eq!(store.input(0).space_from_const(), ram);
    assert_eq!(store.input(1).space, register); // the pointer, RSP
    assert_eq!(store.input(2).space, arch.spaces().space_by_name("unique").unwrap()); // the saved value
    // the SUB writes RSP
    let rsp = decomp.get_register("RSP").unwrap();
    assert_eq!(push.ops[1].output().copied(), Some(rsp));
    assert_eq!(push.ops[1].input(0).space, register);
    assert_eq!(*push.ops[1].input(1), VarnodeData::new(SpaceId::CONSTANT, 8, 8));

    let mov = arch.instruction_pcode(&Address::new(ram, 0x1001)).unwrap();
    assert_eq!((mov.length, mov.ops.len()), (3, 1));
    let ret = arch.instruction_pcode(&Address::new(ram, 0x1005)).unwrap();
    assert_eq!(ret.length, 1);
    assert_eq!(ret.ops.last().unwrap().opcode(), OpCode::CpuiReturn);

    // nothing is mapped at 0x5000
    let err = arch.instruction_pcode(&Address::new(ram, 0x5000)).err().expect("no instruction");
    assert!(matches!(err, InstrPcodeError::BadData(_)), "{err}");
}

#[test]
fn x86_64_load_fill_reads_memory_and_reports_missing_data() {
    let Some(program) = program_for("x86_64_load_fill_reads_memory_and_reports_missing_data", "x86:LE:64:default") else { return };
    add_block(&program, ".text", 0x1000, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let ram = arch.default_data_space();
    let register = arch.spaces().space_by_name("register").unwrap();

    let mut buf = [0u8; 4];
    arch.loader().load_fill(&mut buf, &Address::new(ram, 0x1002)).unwrap();
    assert_eq!(buf, [3, 4, 5, 6]);
    // a read that runs off the end of the block is zero-padded, as DecompileCallback.getBytes
    let mut buf = [0xffu8; 4];
    arch.loader().load_fill(&mut buf, &Address::new(ram, 0x1006)).unwrap();
    assert_eq!(buf, [7, 8, 0, 0]);
    // no byte available
    let mut buf = [0u8; 4];
    let err = arch.loader().load_fill(&mut buf, &Address::new(ram, 0x9000)).unwrap_err();
    assert!(err.0.contains("no data in the loadimage"), "{}", err.0);
    assert!(arch.loader().load_fill(&mut buf, &Address::new(ram, 0xfff)).is_err());
    // the register space holds no bytes
    assert!(arch.loader().load_fill(&mut buf, &Address::new(register, 0)).is_err());
    // an empty request always succeeds
    arch.loader().load_fill(&mut [], &Address::new(ram, 0x9000)).unwrap();
}

#[test]
fn x86_64_tracked_registers_report_program_context_values() {
    let Some(program) = program_for("x86_64_tracked_registers_report_program_context_values", "x86:LE:64:default") else { return };
    add_block(&program, ".text", 0x1000, &[0x90; 16]);
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let ram = arch.default_code_space();
    let space = Language::get_default_space(&**program.get_language());

    let mut context = program.program_context_handle();
    let rbx = context.get_register("RBX").expect("RBX");
    context
        .set_value(&rbx, &ModelAddress::new(space.clone(), 0x1000), &ModelAddress::new(space, 0x1007), Some(0x1234))
        .unwrap();
    let inside = arch.context().tracked_set(&Address::new(ram, 0x1004));
    let rbx_loc = decomp.get_register("RBX").unwrap();
    let hit = inside.iter().find(|t| t.loc == rbx_loc).expect("RBX tracked");
    assert_eq!(hit.val, 0x1234);
    // the value of the low half, trimmed by the tracked-value rule
    let ebx = VarnodeData::new(rbx_loc.space, rbx_loc.offset, 4);
    assert_eq!(arch.context().tracked_value(arch.spaces(), &ebx, &Address::new(ram, 0x1004)), 0x1234);
    let outside = arch.context().tracked_set(&Address::new(ram, 0x1008));
    assert!(outside.iter().all(|t| t.loc != rbx_loc));
    assert_eq!(arch.context().tracked_value(arch.spaces(), &ebx, &Address::new(ram, 0x1008)), 0);
    // processor-context registers are not tracked
    for t in &inside {
        let name = decomp.get_register_name(t.loc.space, t.loc.offset, t.loc.size as i32);
        assert_ne!(name.as_deref(), Some("contextreg"));
    }
}

// ------------------------------------------------------------------------------------------
// ProgramDB, ARM
// ------------------------------------------------------------------------------------------

#[test]
fn arm_space_table_and_stack_spacebase() {
    let Some(program) = program_for("arm_space_table_and_stack_spacebase", "ARM:LE:32:v8") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    eprintln!("ARM spaces:\n{}", describe(&arch).join("\n"));
    let m = arch.spaces();
    assert!(!arch.is_big_endian());
    assert_eq!(arch.unique_base(), program.get_language().get_unique_base());
    assert_eq!(arch.pointer_size(), 4);

    let ram = m.space_by_name("ram").unwrap();
    let register = m.space_by_name("register").unwrap();
    assert_eq!(arch.default_code_space(), ram);
    let r = m.space(ram);
    assert_eq!((r.addr_size(), r.word_size(), r.is_big_endian(), r.delay()), (4, 1, false, 1));
    let stack = arch.stack_space().expect("stack");
    let s = m.space(stack);
    assert_eq!(s.contain(), Some(ram));
    assert_eq!(s.addr_size(), 4);
    assert!(s.stack_grows_negative() && s.is_formal_stack_space());
    let sp = decomp.get_register("sp").expect("sp");
    assert_eq!((sp.space, sp.size), (register, 4));
    assert_eq!(*s.spacebase(0).unwrap(), sp);
    assert_eq!(arch.infer_ptr_spaces()[0], ram);
}

#[test]
fn arm_context_value_distinguishes_thumb_and_arm_and_pcode_follows() {
    let Some(program) = program_for("arm_context_value_distinguishes_thumb_and_arm_and_pcode_follows", "ARM:LE:32:v8") else { return };
    // 0x1000: ARM `bx lr`; 0x2000: Thumb `bx lr`
    add_block(&program, ".arm", 0x1000, &[0x1e, 0xff, 0x2f, 0xe1]);
    add_block(&program, ".thumb", 0x2000, &[0x70, 0x47, 0x00, 0xbf]);
    let space = Language::get_default_space(&**program.get_language());
    let mut context = program.program_context_handle();
    let tmode = context.get_register("TMode").expect("TMode");
    assert!(tmode.is_processor_context());
    context
        .set_value(&tmode, &ModelAddress::new(space.clone(), 0x2000), &ModelAddress::new(space, 0x2003), Some(1))
        .unwrap();

    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let ram = arch.default_code_space();

    assert_eq!(decomp.context_value("TMode", &Address::new(ram, 0x1000)), Some(0));
    assert_eq!(decomp.context_value("TMode", &Address::new(ram, 0x2000)), Some(1));
    assert_eq!(decomp.context_value("TMode", &Address::new(ram, 0x2002)), Some(1));
    assert_eq!(decomp.context_value("NoSuchContext", &Address::new(ram, 0x1000)), None);

    // the program context is a tracked set that leaves the context register out
    let tracked = arch.context().tracked_set(&Address::new(ram, 0x2000));
    let tmode_loc = decomp.get_register("TMode").unwrap();
    assert!(tracked.iter().all(|t| t.loc != tmode_loc));

    // each mode decodes with its own length, and both end in an indirect jump through lr
    let arm = arch.instruction_pcode(&Address::new(ram, 0x1000)).unwrap();
    assert_eq!(arm.length, 4);
    let thumb = arch.instruction_pcode(&Address::new(ram, 0x2000)).unwrap();
    assert_eq!(thumb.length, 2);
    for p in [&arm, &thumb] {
        let codes: Vec<OpCode> = p.ops.iter().map(|o| o.opcode()).collect();
        eprintln!("ARM bx lr: {codes:?}");
        assert!(matches!(codes.last(), Some(OpCode::CpuiReturn | OpCode::CpuiBranchind)), "{codes:?}");
    }
}

/// `DecompileCallback.pseudoDisassemble` decodes with the context register value at the function's entry, not at
/// the address asked for: a Thumb function's jump-table target carries no `TMode` of its own in the listing, and the
/// bytes there are still Thumb instructions.
#[test]
fn pseudo_disassembly_uses_the_context_of_the_function_entry() {
    let Some(program) = program_for("pseudo_disassembly_uses_the_context_of_the_function_entry", "ARM:LE:32:v8") else { return };
    // Thumb `nop`, then `bx lr` at 0x2002: TMode is set at the entry (0x2000) only
    add_block(&program, ".thumb", 0x2000, &[0x00, 0xbf, 0x70, 0x47, 0x00, 0xbf, 0x00, 0xbf]);
    let space = Language::get_default_space(&**program.get_language());
    let mut context = program.program_context_handle();
    let tmode = context.get_register("TMode").expect("TMode");
    let entry = ModelAddress::new(space.clone(), 0x2000);
    context.set_value(&tmode, &entry, &entry, Some(1)).unwrap();
    drop(context);

    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let ram = arch.default_code_space();

    // outside a decompilation the address is its own entry, with no TMode there: ARM, four bytes
    let arm = decomp.instruction_pcode(&Address::new(ram, 0x2002)).unwrap();
    assert_eq!(arm.length, 4);

    decomp.set_function_entry(&entry);
    let thumb = decomp.instruction_pcode(&Address::new(ram, 0x2002)).unwrap();
    assert_eq!(thumb.length, 2);
    let codes: Vec<OpCode> = thumb.ops.iter().map(|o| o.opcode()).collect();
    assert!(matches!(codes.last(), Some(OpCode::CpuiReturn | OpCode::CpuiBranchind)), "{codes:?}");
}

/// F2: a `call` in code the listing has not disassembled used to panic ("pseudo instruction has
/// no program") because the call-fixup override looks the callee up through the instruction's
/// program. The pseudo-disassembled instruction now belongs to the program, as Java's does.
#[test]
fn x86_64_instruction_pcode_of_undisassembled_call_matches_disassembled() {
    let test = "x86_64_instruction_pcode_of_undisassembled_call_matches_disassembled";
    let (Some(raw), Some(listed)) = (program_for(test, "x86:LE:64:default"), program_for(test, "x86:LE:64:default")) else {
        return;
    };
    // call 0x2000; ret
    let code = [0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3];
    add_block(&raw, ".text", 0x1000, &code);
    add_block(&listed, ".text", 0x1000, &code);
    let space = Language::get_default_space(&**listed.get_language());
    let mut disassembler = crate::program::disassemble::disassembler::Disassembler::get_program_disassembler(
        &listed,
        Arc::new(crate::util::task::DummyMonitor),
        None,
    );
    disassembler.disassemble_program(&listed, &ModelAddress::new(space, 0x1000), None, false);

    let raw_decomp = ProgramDbDecompilerProgram::new(&raw).unwrap();
    let listed_decomp = ProgramDbDecompilerProgram::new(&listed).unwrap();
    let raw_arch = Architecture::from_program(&raw_decomp).unwrap();
    let listed_arch = Architecture::from_program(&listed_decomp).unwrap();
    let at = Address::new(raw_arch.default_code_space(), 0x1000);

    let from_pseudo = raw_arch.instruction_pcode(&at).unwrap();
    let from_listing = listed_arch.instruction_pcode(&at).unwrap();
    assert_eq!(from_pseudo.length, 5);
    assert_eq!(from_pseudo.length, from_listing.length);
    let shape = |p: &InstrPcode| {
        p.ops.iter().map(|o| (o.opcode(), o.output().copied(), o.inputs().to_vec())).collect::<Vec<_>>()
    };
    assert_eq!(shape(&from_pseudo), shape(&from_listing));
    assert_eq!(from_pseudo.ops.last().unwrap().opcode(), OpCode::CpuiCall);
}

/// `<aggressivetrim signext="true"/>` (the MIPS64 compiler specifications) turns on `aggressive_ext_trim`; without
/// the element it stays off.
#[test]
fn aggressivetrim_signext_turns_on_aggressive_ext_trim() {
    let program = toy(0);
    assert!(!Architecture::from_program(&program).unwrap().aggressive_ext_trim());
    let mut program = toy(0);
    program.cspec_extra = |e| {
        e.open_element(ELEM_AGGRESSIVETRIM).unwrap();
        e.write_bool(ATTRIB_SIGNEXT, true).unwrap();
        e.close_element(ELEM_AGGRESSIVETRIM).unwrap();
    };
    assert!(Architecture::from_program(&program).unwrap().aggressive_ext_trim());
}
