//! Models decoded from hand-encoded specifications over a toy machine.
//!
//! The machine is 32-bit with `ram`, `register` and `unique`, general registers `r0`-`r3`
//! (4 bytes at 0, 4, 8, 12), floating-point registers `f0`, `f1` (8 bytes at 0x20, 0x28), a stack
//! pointer `sp` (0x40) and `lr` (0x44). The `stack` space gets index 8 once the architecture
//! has decoded `<stackpointer>`.
//!
//! The default convention `__std` is: floating-point arguments in `f0`, `f1`; integers in `r0`-`r3`;
//! then the stack, in slots of 4 bytes starting at `stack+4`. Return values in `r0` or `f0`.
//! A structure of 8 bytes is *joined* from consecutive registers; anything of 17 bytes or more
//! is passed by pointer; a return value of 9 bytes or more comes back through a hidden pointer.

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::arch::{
    Architecture, DecompilerProgram, InstrPcode, InstrPcodeError, MappedSymbol, NamespaceNode, ProgramFunction, SymbolQuery,
};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::*;
use crate::decompiler::core::global_context::TrackedSet;
use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::load_image::DataUnavailError;
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::types::{Metatype, TypeClass};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::PackedEncode;

use super::{factory_for, struct_of, ty};

pub(crate) const UNIQ: SpaceId = SpaceId(2);
pub(crate) const RAM: SpaceId = SpaceId(3);
pub(crate) const REG: SpaceId = SpaceId(4);
pub(crate) const STACK: SpaceId = SpaceId(8);

/// The stack space as the packed encoder sees it: written as the special `stack` code.
pub(crate) fn marshal_stack() -> std::sync::Arc<crate::program::model::address::AddressSpace> {
    crate::program::model::address::AddressSpace::new(
        "stack",
        32,
        1,
        crate::program::model::address::AddressSpaceType::Stack,
        0,
    )
}

pub(crate) type Enc = PackedEncode<Vec<u8>>;

pub(crate) struct Toy {
    big_endian: bool,
    cspec: Vec<u8>,
    /// The packed `<processor_spec>` document, empty for a machine with none (D14 tests of the
    /// segment op).
    pub(crate) pspec: Vec<u8>,
    /// The user-defined op names, by index.
    pub(crate) userops: &'static [&'static str],
    /// The p-code of an injection payload, if the machine has any (D14 tests of live injection).
    pub(crate) injects: Option<fn(&str, &InjectContext) -> CoreResult<Vec<PcodeOpRaw>>>,
    /// The bytes of `ram`, as `(offset, bytes)` runs (D24a tests of jump-table emulation). A read
    /// that starts inside a run and runs past it is zero-filled, as the ProgramDB seam does.
    pub(crate) image: Vec<(u64, Vec<u8>)>,
}

fn regs() -> Vec<(&'static str, VarnodeData)> {
    vec![
        ("r0", VarnodeData::new(REG, 0x00, 4)),
        ("r1", VarnodeData::new(REG, 0x04, 4)),
        ("r2", VarnodeData::new(REG, 0x08, 4)),
        ("r3", VarnodeData::new(REG, 0x0c, 4)),
        ("f0", VarnodeData::new(REG, 0x20, 8)),
        ("f1", VarnodeData::new(REG, 0x28, 8)),
        ("sp", VarnodeData::new(REG, 0x40, 4)),
        ("lr", VarnodeData::new(REG, 0x44, 4)),
        // the registers of the C++ `testfuncproto` machine (the Toy language), in a block of their own
        ("r4", VarnodeData::new(REG, 0x50, 4)),
        ("r5", VarnodeData::new(REG, 0x54, 4)),
        ("r8", VarnodeData::new(REG, 0x60, 4)),
        ("r9", VarnodeData::new(REG, 0x64, 4)),
        ("r10", VarnodeData::new(REG, 0x68, 4)),
        ("r10l", VarnodeData::new(REG, 0x68, 2)),
        ("r11", VarnodeData::new(REG, 0x6c, 4)),
        ("r12", VarnodeData::new(REG, 0x70, 4)),
        ("r12l", VarnodeData::new(REG, 0x70, 2)),
    ]
}

impl RegisterLookup for Toy {
    fn get_register(&self, name: &str) -> Option<VarnodeData> {
        regs().into_iter().find(|r| r.0 == name).map(|r| r.1)
    }
    fn get_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        regs()
            .into_iter()
            .find(|(_, v)| v.space == space && v.offset <= offset && offset + size as u64 <= v.offset + v.size as u64)
            .map(|r| r.0.to_string())
    }
    fn get_exact_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        regs()
            .into_iter()
            .find(|(_, v)| v.space == space && v.offset == offset && v.size as i32 == size)
            .map(|r| r.0.to_string())
    }
}

fn space_element(e: &mut Enc, tag: ElementId, name: &str, index: i64, size: i64, delay: i64, be: bool) {
    e.open_element(tag).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.write_signed_integer(ATTRIB_INDEX, index).unwrap();
    e.write_signed_integer(ATTRIB_SIZE, size).unwrap();
    e.write_bool(ATTRIB_BIGENDIAN, be).unwrap();
    e.write_signed_integer(ATTRIB_DELAY, delay).unwrap();
    e.write_bool(ATTRIB_PHYSICAL, true).unwrap();
    e.close_element(tag).unwrap();
}

impl DecompilerProgram for Toy {
    fn translator_spec(&self) -> CoreResult<Vec<u8>> {
        let mut e = PackedEncode::new(Vec::new());
        e.open_element(ELEM_SLEIGH)?;
        e.write_bool(ATTRIB_BIGENDIAN, self.big_endian)?;
        e.write_unsigned_integer(ATTRIB_UNIQBASE, 0x100)?;
        e.open_element(ELEM_SPACES)?;
        e.write_string(ATTRIB_DEFAULTSPACE, "ram")?;
        e.open_element(ELEM_SPACE_OTHER)?;
        e.write_string(ATTRIB_NAME, "OTHER")?;
        e.write_signed_integer(ATTRIB_INDEX, 1)?;
        e.write_signed_integer(ATTRIB_SIZE, 8)?;
        e.close_element(ELEM_SPACE_OTHER)?;
        space_element(&mut e, ELEM_SPACE_UNIQUE, "unique", UNIQ.0 as i64, 4, 0, self.big_endian);
        space_element(&mut e, ELEM_SPACE, "ram", RAM.0 as i64, 4, 1, self.big_endian);
        space_element(&mut e, ELEM_SPACE, "register", REG.0 as i64, 4, 0, self.big_endian);
        e.close_element(ELEM_SPACES)?;
        e.close_element(ELEM_SLEIGH)?;
        Ok(e.into_inner())
    }

    fn compiler_spec(&self) -> CoreResult<Vec<u8>> {
        Ok(self.cspec.clone())
    }

    fn default_data_space(&self) -> CoreResult<SpaceId> {
        Ok(RAM)
    }

    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
        if addr.space == RAM {
            for (start, bytes) in &self.image {
                let end = start + bytes.len() as u64;
                if addr.offset >= *start && addr.offset < end {
                    buf.fill(0);
                    for (i, b) in buf.iter_mut().enumerate() {
                        let at = addr.offset + i as u64;
                        if at < end {
                            *b = bytes[(at - start) as usize];
                        }
                    }
                    return Ok(());
                }
            }
        }
        Err(DataUnavailError("no image".into()))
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

    fn processor_spec(&self) -> CoreResult<Vec<u8>> {
        Ok(self.pspec.clone())
    }

    fn inject_pcode(&self, name: &str, kind: InjectKind, context: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
        match self.injects {
            Some(f) => f(name, context),
            None => Err(CoreError::low(format!("Could not retrieve injection: {name} (type {})", kind.code()))),
        }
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

// ------------------------------------------------------------------------------------------
// A tiny encoder for specifications
// ------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub(crate) enum Loc {
    Reg(&'static str),
    Stack(u64),
}

fn loc(e: &mut Enc, l: Loc) {
    match l {
        Loc::Reg(name) => {
            e.open_element(ELEM_REGISTER).unwrap();
            e.write_string(ATTRIB_NAME, name).unwrap();
            e.close_element(ELEM_REGISTER).unwrap();
        }
        Loc::Stack(off) => {
            e.open_element(ELEM_ADDR).unwrap();
            e.write_space(ATTRIB_SPACE, &marshal_stack()).unwrap();
            e.write_unsigned_integer(ATTRIB_OFFSET, off).unwrap();
            e.close_element(ELEM_ADDR).unwrap();
        }
    }
}

pub(crate) fn pentry(e: &mut Enc, minsize: i64, maxsize: i64, align: i64, storage: Option<&str>, ext: Option<&str>, l: Loc) {
    e.open_element(ELEM_PENTRY).unwrap();
    e.write_signed_integer(ATTRIB_MINSIZE, minsize).unwrap();
    e.write_signed_integer(ATTRIB_MAXSIZE, maxsize).unwrap();
    if align != 0 {
        e.write_signed_integer(ATTRIB_ALIGN, align).unwrap();
    }
    if let Some(s) = storage {
        e.write_string(ATTRIB_STORAGE, s).unwrap();
    }
    if let Some(x) = ext {
        e.write_string(ATTRIB_EXTENSION, x).unwrap();
    }
    loc(e, l);
    e.close_element(ELEM_PENTRY).unwrap();
}

pub(crate) fn reg_list(e: &mut Enc, tag: ElementId, names: &[&'static str]) {
    e.open_element(tag).unwrap();
    for n in names {
        loc(e, Loc::Reg(n));
    }
    e.close_element(tag).unwrap();
}

pub(crate) fn datatype(e: &mut Enc, name: &str, min: Option<i64>, max: Option<i64>, sizes: Option<&str>) {
    e.open_element(ELEM_DATATYPE).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    if let Some(m) = min {
        e.write_unsigned_integer(ATTRIB_MINSIZE, m as u64).unwrap();
    }
    if let Some(m) = max {
        e.write_unsigned_integer(ATTRIB_MAXSIZE, m as u64).unwrap();
    }
    if let Some(s) = sizes {
        e.write_string(ATTRIB_SIZES, s).unwrap();
    }
    e.close_element(ELEM_DATATYPE).unwrap();
}

pub(crate) fn rule(e: &mut Enc, filter: impl FnOnce(&mut Enc), action: ElementId, attrs: impl FnOnce(&mut Enc)) {
    e.open_element(ELEM_RULE).unwrap();
    filter(e);
    e.open_element(action).unwrap();
    attrs(e);
    e.close_element(action).unwrap();
    e.close_element(ELEM_RULE).unwrap();
}

fn stackpointer(e: &mut Enc, positive_growth: bool) {
    e.open_element(ELEM_STACKPOINTER).unwrap();
    e.write_string(ATTRIB_REGISTER, "sp").unwrap();
    e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
    if positive_growth {
        e.write_string(ATTRIB_GROWTH, "positive").unwrap();
    }
    e.close_element(ELEM_STACKPOINTER).unwrap();
}

fn returnaddress(e: &mut Enc) {
    e.open_element(ELEM_RETURNADDRESS).unwrap();
    e.open_element(ELEM_VARNODE).unwrap();
    e.write_space(ATTRIB_SPACE, &marshal_stack()).unwrap();
    e.write_unsigned_integer(ATTRIB_OFFSET, 0).unwrap();
    e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
    e.close_element(ELEM_VARNODE).unwrap();
    e.close_element(ELEM_RETURNADDRESS).unwrap();
}

/// The `__std` prototype. `kbc` is the `killedbycall` attribute of its input list.
fn std_prototype(e: &mut Enc, name: &str, extrapop: i64, kbc: bool) {
    e.open_element(ELEM_PROTOTYPE).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.write_signed_integer(ATTRIB_EXTRAPOP, extrapop).unwrap();
    e.write_signed_integer(ATTRIB_STACKSHIFT, 4).unwrap();
    e.open_element(ELEM_INPUT).unwrap();
    if kbc {
        e.write_bool(ATTRIB_KILLEDBYCALL, true).unwrap();
    }
    pentry(e, 4, 8, 0, Some("float"), None, Loc::Reg("f0"));
    pentry(e, 4, 8, 0, Some("float"), None, Loc::Reg("f1"));
    pentry(e, 1, 4, 0, None, Some("zero"), Loc::Reg("r0"));
    pentry(e, 1, 4, 0, None, None, Loc::Reg("r1"));
    pentry(e, 1, 4, 0, None, None, Loc::Reg("r2"));
    pentry(e, 1, 4, 0, None, None, Loc::Reg("r3"));
    pentry(e, 1, 100, 4, None, None, Loc::Stack(4));
    rule(e, |e| datatype(e, "struct", None, None, Some("8")), ELEM_JOIN, |_| {});
    rule(e, |e| datatype(e, "any", Some(17), None, None), ELEM_CONVERT_TO_PTR, |_| {});
    e.close_element(ELEM_INPUT).unwrap();
    e.open_element(ELEM_OUTPUT).unwrap();
    pentry(e, 4, 8, 0, Some("float"), None, Loc::Reg("f0"));
    pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
    rule(
        e,
        |e| datatype(e, "any", Some(9), None, None),
        ELEM_HIDDEN_RETURN,
        |e| e.write_string(ATTRIB_STRATEGY, "normalparam").unwrap(),
    );
    e.close_element(ELEM_OUTPUT).unwrap();
    reg_list(e, ELEM_UNAFFECTED, &["sp"]);
    reg_list(e, ELEM_KILLEDBYCALL, &["r0", "r1"]);
    e.close_element(ELEM_PROTOTYPE).unwrap();
}

fn std_spec(e: &mut Enc) {
    e.open_element(ELEM_DEFAULT_PROTO).unwrap();
    std_prototype(e, "__std", 4, false);
    e.close_element(ELEM_DEFAULT_PROTO).unwrap();
}

pub(crate) fn build(be: bool, positive_growth: bool, body: impl FnOnce(&mut Enc)) -> Toy {
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_COMPILER_SPEC).unwrap();
    stackpointer(&mut e, positive_growth);
    returnaddress(&mut e);
    body(&mut e);
    e.close_element(ELEM_COMPILER_SPEC).unwrap();
    Toy { big_endian: be, cspec: e.into_inner(), pspec: Vec::new(), userops: &[], injects: None, image: Vec::new() }
}

fn std_toy() -> Toy {
    build(false, false, std_spec)
}

fn error_of(toy: &Toy) -> String {
    Architecture::from_program(toy).err().expect("the specification is bad").to_string()
}

pub(crate) fn r(offset: u64, size: u32) -> VarnodeData {
    VarnodeData::new(REG, offset, size)
}

pub(crate) fn a(space: SpaceId, offset: u64) -> Address {
    Address::new(space, offset)
}

// ------------------------------------------------------------------------------------------
// Decoding
// ------------------------------------------------------------------------------------------

#[test]
fn decodes_the_default_model() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    assert_eq!(arch.models().len(), 1);
    let id = arch.default_model().unwrap();
    assert_eq!(arch.model_by_name("__std"), Some(id));
    assert!(arch.has_model("__std") && !arch.has_model("nothing"));
    let m = arch.model(id);
    assert_eq!(m.name(), "__std");
    assert_eq!(m.extra_pop(), 4);
    assert!(!m.print_in_decl(), "the default model is not printed in declarations");
    assert!(!m.has_this_pointer() && !m.is_constructor() && !m.is_merged() && !m.is_unknown());
    assert_eq!(m.alias_parent(), None);
    assert!(m.is_stack_grows_negative());
    assert_eq!(m.spacebase(), Some(STACK));
    assert_eq!(arch.eval_current_model(), None);
    assert_eq!(arch.default_return_addr(), Some(&VarnodeData::new(STACK, 0, 4)));

    // input: f0 f1 | r0 r1 r2 r3 stack, one group each
    let input = m.input();
    assert_eq!(input.kind(), ListKind::Standard);
    assert_eq!(input.entries().len(), 7);
    assert_eq!(input.num_groups(), 7);
    assert_eq!(input.resource_starts(), &[0, 2, 7]);
    let groups: Vec<i32> = input.entries().iter().map(|e| e.group()).collect();
    assert_eq!(groups, [0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(input.entries()[0].type_class(), TypeClass::Float);
    assert!(input.entries()[0].is_first_in_class() && !input.entries()[1].is_first_in_class());
    assert!(input.entries()[2].is_first_in_class() && !input.entries()[3].is_first_in_class());
    assert_eq!(input.extract_tiles(TypeClass::Float), [0, 1]);
    assert_eq!(input.extract_tiles(TypeClass::General), [2, 3, 4, 5]);
    assert_eq!(input.stack_entry_index(), Some(6));
    let stack = input.stack_entry().unwrap();
    assert_eq!((stack.space(), stack.base(), stack.size(), stack.align()), (STACK, 4, 100, 4));
    assert!(!stack.is_exclusion() && !stack.is_reverse_stack());
    assert_eq!(input.spacebase(), Some(STACK));
    assert_eq!(input.model_rules().len(), 2);
    assert_eq!(input.max_delay(), 1); // the stack space delays one more than the register space

    let output = m.output();
    assert_eq!(output.kind(), ListKind::StandardOut);
    assert_eq!(output.entries().len(), 2);
    assert_eq!(output.num_groups(), 2);
    assert_eq!(output.model_rules().len(), 1);
    assert!(m.is_auto_killed_by_call(), "no rule can affect the output, so the legacy killed-by-call applies");
    assert_eq!(output.spacebase(), None);
}

#[test]
fn model_effects_ranges_and_return_address() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let m = arch.model(arch.default_model().unwrap());
    let effects: Vec<(EffectKind, VarnodeData)> = m.effects().iter().map(|e| (e.kind(), *e.range())).collect();
    assert_eq!(
        effects,
        [
            (EffectKind::KilledByCall, r(0, 4)),
            (EffectKind::KilledByCall, r(4, 4)),
            (EffectKind::Unaffected, r(0x40, 4)),
            // no <returnaddress> in the prototype: the specification's default is added
            (EffectKind::ReturnAddress, VarnodeData::new(STACK, 0, 4)),
        ]
    );
    assert_eq!(EffectKind::Unaffected.value(), 1);
    assert_eq!(EffectKind::Unknown.value(), 4);
    // the stack grows toward lower addresses: locals are negative offsets, parameters positive
    let local: Vec<_> = m.local_range().iter().collect();
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].space, STACK);
    // the default local range is half of the stack space, at most 0x7fffffff bytes (`defaultLocalRange`)
    assert_eq!((local[0].first, local[0].last), (0xffff_ffff - 0x7fff_ffff, 0xffff_ffff));
    // the range of the stack parameters comes from the input list
    let params: Vec<_> = m.param_range().iter().collect();
    assert_eq!(params.len(), 1);
    assert_eq!((params[0].space, params[0].first, params[0].last), (STACK, 4, 103));
    assert_eq!(m.inject_upon_entry(), None);
    assert!(m.likely_trash().is_empty() && m.internal_storage().is_empty());
}

#[test]
fn effect_lookup() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let m = arch.model(arch.default_model().unwrap());
    let sp = a(REG, 0x40);
    assert_eq!(m.has_effect(arch.spaces(), &sp, 4), EffectKind::Unaffected);
    assert_eq!(m.has_effect(arch.spaces(), &a(REG, 0x41), 2), EffectKind::Unaffected, "inside the record");
    assert_eq!(m.has_effect(arch.spaces(), &sp, 8), EffectKind::Unknown, "extends past the record");
    assert_eq!(m.has_effect(arch.spaces(), &a(REG, 0x10), 4), EffectKind::Unknown);
    assert_eq!(m.has_effect(arch.spaces(), &a(REG, 0), 4), EffectKind::KilledByCall);
    assert_eq!(m.has_effect(arch.spaces(), &a(STACK, 0), 4), EffectKind::ReturnAddress);
    assert_eq!(m.has_effect(arch.spaces(), &a(UNIQ, 0x500), 2), EffectKind::Unaffected, "unique is always local");

    // a record of size 0 stands for the whole space
    let whole = [EffectRecord::new(VarnodeData::new(RAM, 0, 0), EffectKind::Unaffected)];
    assert_eq!(ProtoModel::lookup_effect(&whole, arch.spaces(), &a(RAM, 0x1234), 4), EffectKind::Unaffected);
    assert_eq!(ProtoModel::lookup_effect(&whole, arch.spaces(), &a(REG, 0x1234), 4), EffectKind::Unknown);

    // lookupRecord: the index of an exact match, else -1 (no overlap) or -2 (overlap)
    let list = m.effects();
    assert_eq!(ProtoModel::lookup_record(list, arch.spaces(), list.len(), &a(REG, 4), 4), 1);
    assert_eq!(ProtoModel::lookup_record(list, arch.spaces(), list.len(), &a(REG, 2), 4), -2);
    assert_eq!(ProtoModel::lookup_record(list, arch.spaces(), list.len(), &a(REG, 0x10), 4), -1);
    assert_eq!(ProtoModel::lookup_record(list, arch.spaces(), 0, &a(REG, 4), 4), -1);
    assert_eq!(ProtoModel::lookup_record(list, arch.spaces(), 1, &a(REG, 4), 4), -1, "only the first record is searched");
    assert_eq!(EffectRecord::unknown(&sp, 4).kind(), EffectKind::Unknown);
}

#[test]
fn killedbycall_input_generates_effects_for_register_entries() {
    let toy = build(false, false, |e| {
        e.open_element(ELEM_DEFAULT_PROTO).unwrap();
        std_prototype(e, "__kbc", 0, true);
        e.close_element(ELEM_DEFAULT_PROTO).unwrap();
    });
    let arch = Architecture::from_program(&toy).unwrap();
    let m = arch.model(arch.default_model().unwrap());
    let kbc: Vec<VarnodeData> =
        m.effects().iter().filter(|e| e.kind() == EffectKind::KilledByCall).map(|e| *e.range()).collect();
    // f0 f1 r0 r1 r2 r3 (the stack entry is not a register), duplicates with the <killedbycall> list kept
    assert!(kbc.contains(&r(0x20, 8)) && kbc.contains(&r(0x28, 8)));
    assert!(kbc.contains(&r(8, 4)) && kbc.contains(&r(0xc, 4)));
    assert!(!kbc.iter().any(|v| v.space == STACK));
    assert_eq!(kbc.iter().filter(|v| **v == r(0, 4)).count(), 2);
}

#[test]
fn aliases_unknown_models_and_names() {
    let toy = build(false, false, |e| {
        std_spec(e);
        e.open_element(ELEM_MODELALIAS).unwrap();
        e.write_string(ATTRIB_NAME, "__thiscall").unwrap();
        e.write_string(ATTRIB_PARENT, "__std").unwrap();
        e.close_element(ELEM_MODELALIAS).unwrap();
        e.open_element(ELEM_MODELALIAS).unwrap();
        e.write_string(ATTRIB_NAME, "__cdecl").unwrap();
        e.write_string(ATTRIB_PARENT, "__std").unwrap();
        e.close_element(ELEM_MODELALIAS).unwrap();
    });
    let mut arch = Architecture::from_program(&toy).unwrap();
    let std = arch.model_by_name("__std").unwrap();
    let this = arch.model_by_name("__thiscall").unwrap();
    let cdecl = arch.model_by_name("__cdecl").unwrap();
    assert_eq!(arch.models().len(), 3);
    assert_eq!(arch.model(this).alias_parent(), Some(std));
    assert!(arch.model(this).has_this_pointer(), "a model named __thiscall has a this pointer");
    assert!(!arch.model(cdecl).has_this_pointer());
    assert!(arch.model(cdecl).print_in_decl(), "the alias does not inherit the default's printing");
    assert_eq!(arch.model(cdecl).input().entries().len(), arch.model(std).input().entries().len());
    assert_eq!(arch.model(cdecl).extra_pop(), 4);
    assert_eq!(arch.model(cdecl).effects(), arch.model(std).effects());
    assert!(ProtoModel::is_compatible(arch.models(), std, cdecl));
    assert!(ProtoModel::is_compatible(arch.models(), cdecl, std));
    assert!(ProtoModel::is_compatible(arch.models(), std, std));
    assert!(!ProtoModel::is_compatible(arch.models(), this, cdecl), "two aliases are not compatible");

    // alias errors
    assert!(arch.create_model_alias("x", "nothing").unwrap_err().to_string().contains("non-existent"));
    assert!(arch.create_model_alias("x", "__cdecl").unwrap_err().to_string().contains("alias of an alias"));
    assert!(arch.create_model_alias("__cdecl", "__std").unwrap_err().to_string().contains("Duplicate"));

    // an unknown model adopts the default's behavior
    let unknown = arch.create_unknown_model("mystery").unwrap();
    let u = arch.model(unknown);
    assert!(u.is_unknown());
    assert_eq!(u.placeholder_model(), Some(std));
    assert_eq!(u.alias_parent(), Some(std));
    assert_eq!(u.input().entries().len(), 7);
    assert!(u.print_in_decl());
    assert_eq!(arch.model_by_name("mystery"), Some(unknown));
    let internal = arch.create_unknown_model("unknown").unwrap();
    assert!(!arch.model(internal).print_in_decl(), "\"unknown\" is reserved and not printed");
    assert!(arch.create_unknown_model("mystery").is_err());

    // changing the default flips the printing flags
    arch.set_default_model(cdecl);
    assert!(arch.model(std).print_in_decl());
    assert!(!arch.model(cdecl).print_in_decl());
    assert_eq!(arch.default_model(), Some(cdecl));
}

#[test]
fn decode_errors() {
    // two models of one name
    let toy = build(false, false, |e| {
        std_spec(e);
        std_prototype(e, "__std", 4, false);
    });
    assert!(error_of(&toy).contains("Duplicate ProtoModel name"));

    // two default models
    let toy = build(false, false, |e| {
        e.open_element(ELEM_DEFAULT_PROTO).unwrap();
        std_prototype(e, "__a", 4, false);
        std_prototype(e, "__b", 4, false);
        e.close_element(ELEM_DEFAULT_PROTO).unwrap();
    });
    assert!(error_of(&toy).contains("More than one default"));

    // a model without extrapop
    let toy = build(false, false, |e| {
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "bad").unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
    });
    assert!(error_of(&toy).contains("Missing prototype attributes"));

    // unknown strategy
    let toy = build(false, false, |e| {
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "bad").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.write_string(ATTRIB_STRATEGY, "nonsense").unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
    });
    assert!(error_of(&toy).contains("Unknown strategy type"));

    // unknown element
    let toy = build(false, false, |e| {
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "bad").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.open_element(ELEM_SPACEBASE).unwrap();
        e.close_element(ELEM_SPACEBASE).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
    });
    assert!(error_of(&toy).contains("Unknown element in prototype"));

    // eval of a model that does not exist
    let toy = build(false, false, |e| {
        std_spec(e);
        e.open_element(ELEM_EVAL_CALLED_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "nothing").unwrap();
        e.close_element(ELEM_EVAL_CALLED_PROTOTYPE).unwrap();
    });
    assert!(error_of(&toy).contains("Unknown prototype model name"));

    // storage classes must be ordered: float entries may not follow general ones
    let toy = build(false, false, |e| {
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "bad").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.open_element(ELEM_INPUT).unwrap();
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
        pentry(e, 4, 8, 0, Some("float"), None, Loc::Reg("f0"));
        e.close_element(ELEM_INPUT).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
    });
    assert!(error_of(&toy).contains("ordered by storage class"));

    // an entry that is not fully specified
    let toy = build(false, false, |e| {
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "bad").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.open_element(ELEM_INPUT).unwrap();
        e.open_element(ELEM_PENTRY).unwrap();
        e.write_signed_integer(ATTRIB_MAXSIZE, 4).unwrap();
        loc(e, Loc::Reg("r0"));
        e.close_element(ELEM_PENTRY).unwrap();
        e.close_element(ELEM_INPUT).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
    });
    assert!(error_of(&toy).contains("not fully specified"));

    // rules after entries only
    let toy = build(false, false, |e| {
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "bad").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.open_element(ELEM_INPUT).unwrap();
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
        rule(e, |e| datatype(e, "any", None, None, None), ELEM_CONVERT_TO_PTR, |_| {});
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r1"));
        e.close_element(ELEM_INPUT).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
    });
    assert!(error_of(&toy).contains("must come before any <modelrule>"));

    // a rule needing the stack when the list has none
    let toy = build(false, false, |e| {
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "bad").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.open_element(ELEM_INPUT).unwrap();
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
        rule(e, |e| datatype(e, "any", None, None, None), ELEM_GOTO_STACK, |_| {});
        e.close_element(ELEM_INPUT).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
    });
    assert!(error_of(&toy).contains("goto_stack"));

    // a group whose entries cannot be told apart
    let toy = build(false, false, |e| {
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "bad").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.open_element(ELEM_INPUT).unwrap();
        e.open_element(ELEM_GROUP).unwrap();
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r1"));
        e.close_element(ELEM_GROUP).unwrap();
        e.close_element(ELEM_INPUT).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
    });
    assert!(error_of(&toy).contains("distinguished by size or type"));
}

#[test]
fn groups_overlaps_and_strategies() {
    // groups share a group number; an entry containing earlier entries takes their groups
    let toy = build(false, false, |e| {
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "grouped").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.open_element(ELEM_INPUT).unwrap();
        for (fl, gp) in [("f0", "r0"), ("f1", "r1")] {
            e.open_element(ELEM_GROUP).unwrap();
            pentry(e, 4, 8, 0, Some("float"), None, Loc::Reg(fl));
            pentry(e, 1, 4, 0, None, None, Loc::Reg(gp));
            e.close_element(ELEM_GROUP).unwrap();
        }
        e.close_element(ELEM_INPUT).unwrap();
        e.open_element(ELEM_OUTPUT).unwrap();
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r1"));
        // r0 and r1 together: the range 0..8 is not a register, but contains both
        e.open_element(ELEM_PENTRY).unwrap();
        e.write_signed_integer(ATTRIB_MINSIZE, 5).unwrap();
        e.write_signed_integer(ATTRIB_MAXSIZE, 8).unwrap();
        loc(e, Loc::Reg("f0"));
        e.close_element(ELEM_PENTRY).unwrap();
        e.close_element(ELEM_OUTPUT).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
        // the register strategy
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "regs").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.write_string(ATTRIB_STRATEGY, "register").unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
    });
    let arch = Architecture::from_program(&toy).unwrap();
    let m = arch.model(arch.model_by_name("grouped").unwrap());
    let input = m.input();
    let groups: Vec<Vec<i32>> = input.entries().iter().map(|e| e.all_groups().to_vec()).collect();
    assert_eq!(groups, [vec![0], vec![0], vec![1], vec![1]]);
    assert!(input.entries().iter().all(|e| e.is_grouped()));
    assert_eq!(input.num_groups(), 2);
    assert_eq!(input.resource_starts(), &[0, 2], "grouped entries are one general section");
    assert!(input.entries()[0].group_overlap(&input.entries()[1]));
    assert!(!input.entries()[0].group_overlap(&input.entries()[2]));
    // a float entry and a general entry in one group both have slot = group
    assert_eq!(input.entries()[1].slot(&a(REG, 0), 0), 0);
    assert_eq!(input.entries()[3].slot(&a(REG, 4), 0), 1);

    let regs_model = arch.model(arch.model_by_name("regs").unwrap());
    assert_eq!(regs_model.input().kind(), ListKind::Register);
    assert_eq!(regs_model.output().kind(), ListKind::RegisterOut);
    assert_eq!(ListKind::Merged.value(), 4);
}

// ------------------------------------------------------------------------------------------
// Entries
// ------------------------------------------------------------------------------------------

#[test]
fn entry_containment_and_justification_little_endian() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let sp = arch.spaces();
    let m = arch.model(arch.default_model().unwrap());
    let input = m.input();
    let r0 = &input.entries()[2];
    let stack = &input.entries()[6];

    assert_eq!(r0.justified_contain(sp, &a(REG, 0), 4), 0);
    assert_eq!(r0.justified_contain(sp, &a(REG, 0), 2), 0, "little endian: low bytes at the low address");
    assert_eq!(r0.justified_contain(sp, &a(REG, 2), 2), 2);
    assert_eq!(r0.justified_contain(sp, &a(REG, 1), 1), 1);
    assert_eq!(r0.justified_contain(sp, &a(REG, 0), 8), -1);
    assert_eq!(r0.justified_contain(sp, &a(REG, 4), 4), -1);
    assert_eq!(r0.justified_contain(sp, &a(RAM, 0), 4), -1);

    assert!(r0.contained_by(&a(REG, 0), 8) && r0.contained_by(&a(REG, 0), 4));
    assert!(!r0.contained_by(&a(REG, 0), 2) && !r0.contained_by(&a(REG, 1), 8));
    assert!(r0.intersects(&a(REG, 0), 8) && r0.intersects(&a(REG, 0), 1) && r0.intersects(&a(REG, 1), 2));
    // (as in C++, a range that starts inside the entry and extends past it does not "intersect")
    assert!(!r0.intersects(&a(REG, 2), 8));
    assert!(!r0.intersects(&a(REG, 4), 4) && !r0.intersects(&a(RAM, 0), 4));
    assert!(r0.subsumes_definition(r0));
    assert!(!r0.subsumes_definition(&input.entries()[1]));
    assert!(r0.contains(r0) && !r0.contains(&input.entries()[3]));

    // an aligned entry: the offset is the position within the slot
    assert_eq!(stack.justified_contain(sp, &a(STACK, 4), 4), 0);
    assert_eq!(stack.justified_contain(sp, &a(STACK, 4), 2), 0);
    assert_eq!(stack.justified_contain(sp, &a(STACK, 6), 2), 2);
    assert_eq!(stack.justified_contain(sp, &a(STACK, 3), 1), -1, "before the entry");
    assert_eq!(stack.justified_contain(sp, &a(STACK, 100), 4), 0);
    assert_eq!(stack.justified_contain(sp, &a(STACK, 102), 4), -1, "past the entry");
    assert_eq!(stack.container(sp, &a(STACK, 6), 2), Some(VarnodeData::new(STACK, 4, 4)));
    assert_eq!(stack.container(sp, &a(STACK, 4), 6), Some(VarnodeData::new(STACK, 4, 8)));
    assert_eq!(stack.container(sp, &a(STACK, 0), 4), None);
    assert_eq!(r0.container(sp, &a(REG, 2), 2), Some(r(0, 4)), "an exclusion entry is its own container");
    assert_eq!(r0.container(sp, &a(REG, 2), 4), None);

    // slots of an aligned entry
    assert_eq!(stack.slot(&a(STACK, 4), 0), 6);
    assert_eq!(stack.slot(&a(STACK, 8), 0), 7);
    assert_eq!(stack.slot(&a(STACK, 8), 7), 8);
    assert_eq!(r0.slot(&a(REG, 0), 0), 2);
    assert_eq!(r0.slot(&a(REG, 0), 3), 2);

    // allocating from a slot: 1, 2, and 5-byte values take 1, 1 and 2 slots
    let mut slot = 0;
    assert_eq!(stack.slot_address(sp, &mut slot, 1, 1), SlotAddress::Plain(a(STACK, 4)));
    assert_eq!(slot, 1);
    assert_eq!(stack.slot_address(sp, &mut slot, 5, 1), SlotAddress::Plain(a(STACK, 8)));
    assert_eq!(slot, 3);
    // an 8-byte value wanting 8-byte alignment skips a slot (slot 3 is at byte 12 of the entry)
    assert_eq!(stack.slot_address(sp, &mut slot, 8, 8), SlotAddress::Plain(a(STACK, 20)));
    assert_eq!(slot, 6);
    // too big, and too many
    let mut slot = 24;
    assert_eq!(stack.slot_address(sp, &mut slot, 8, 1), SlotAddress::Invalid);
    assert_eq!(slot, 24);
    // an exclusion entry: only slot 0, and only within its sizes
    let mut slot = 0;
    assert_eq!(r0.slot_address(sp, &mut slot, 2, 1), SlotAddress::Plain(a(REG, 0)));
    assert_eq!(slot, 0);
    assert_eq!(r0.slot_address(sp, &mut slot, 5, 1), SlotAddress::Invalid);
    let mut slot = 1;
    assert_eq!(r0.slot_address(sp, &mut slot, 4, 1), SlotAddress::Invalid);
    let mut slot = 0;
    assert_eq!(input.entries()[0].slot_address(sp, &mut slot, 2, 1), SlotAddress::Invalid, "below the minimum size");

    // extension
    assert_eq!(r0.assumed_extension(sp, &a(REG, 0), 2), (OpCode::CpuiIntZext, Some(r(0, 4))));
    assert_eq!(r0.assumed_extension(sp, &a(REG, 0), 4), (OpCode::CpuiCopy, None));
    assert_eq!(r0.assumed_extension(sp, &a(REG, 2), 2), (OpCode::CpuiCopy, None), "not justified");
    assert_eq!(input.entries()[3].assumed_extension(sp, &a(REG, 4), 2), (OpCode::CpuiCopy, None));
    assert_eq!(input.assumed_extension(sp, &a(REG, 0), 1), (OpCode::CpuiIntZext, Some(r(0, 4))));
    assert_eq!(input.assumed_extension(sp, &a(REG, 4), 1), (OpCode::CpuiCopy, None));
}

#[test]
fn entry_containment_and_justification_big_endian() {
    let toy = build(true, false, std_spec);
    let arch = Architecture::from_program(&toy).unwrap();
    assert!(arch.is_big_endian());
    let sp = arch.spaces();
    let m = arch.model(arch.default_model().unwrap());
    let input = m.input();
    let r0 = &input.entries()[2];
    let stack = &input.entries()[6];
    assert!(r0.is_big_endian() && stack.is_big_endian());

    // big endian: the least significant bytes are at the high address
    assert_eq!(r0.justified_contain(sp, &a(REG, 2), 2), 0);
    assert_eq!(r0.justified_contain(sp, &a(REG, 0), 2), 2);
    assert_eq!(r0.justified_contain(sp, &a(REG, 3), 1), 0);
    // right justified slots
    assert_eq!(stack.justified_contain(sp, &a(STACK, 4), 4), 0);
    assert_eq!(stack.justified_contain(sp, &a(STACK, 6), 2), 0);
    assert_eq!(stack.justified_contain(sp, &a(STACK, 4), 2), 2);
    assert_eq!(stack.justified_contain(sp, &a(STACK, 5), 1), 2);
    // a value shorter than its slot is placed at the end of it
    let mut slot = 0;
    assert_eq!(stack.slot_address(sp, &mut slot, 2, 1), SlotAddress::Plain(a(STACK, 6)));
    assert_eq!(slot, 1);
    assert_eq!(stack.slot_address(sp, &mut slot, 1, 1), SlotAddress::Plain(a(STACK, 11)));
    // the extension container is the whole slot
    assert_eq!(r0.assumed_extension(sp, &a(REG, 2), 2), (OpCode::CpuiIntZext, Some(r(0, 4))));
}

#[test]
fn positive_stack_growth_reverses_the_stack_entry() {
    let toy = build(false, true, std_spec);
    let arch = Architecture::from_program(&toy).unwrap();
    let sp = arch.spaces();
    let m = arch.model(arch.default_model().unwrap());
    assert!(!m.is_stack_grows_negative());
    let stack = m.input().stack_entry().unwrap();
    assert!(stack.is_reverse_stack());
    // slots count down from the end of the 100 byte range (25 slots of 4 bytes)
    let mut slot = 0;
    assert_eq!(stack.slot_address(sp, &mut slot, 4, 1), SlotAddress::Plain(a(STACK, 4 + 96)));
    assert_eq!(stack.slot_address(sp, &mut slot, 8, 1), SlotAddress::Plain(a(STACK, 4 + 88)));
    assert_eq!(stack.slot(&a(STACK, 4 + 96), 0), 6, "the last slot is the first");
    assert_eq!(stack.slot(&a(STACK, 4), 0), 6 + 24);
    // locals are positive offsets, parameters negative: this model has its own parameter range
    let local: Vec<_> = m.local_range().iter().collect();
    assert_eq!((local[0].first, local[0].last), (0, 0x7fff_ffff));
}

// ------------------------------------------------------------------------------------------
// Queries about storage
// ------------------------------------------------------------------------------------------

#[test]
fn parameter_queries() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let sp = arch.spaces();
    let m = arch.model(arch.default_model().unwrap());

    assert!(m.possible_input_param(sp, &a(REG, 8), 4));
    assert!(m.possible_input_param(sp, &a(REG, 8), 1));
    assert!(!m.possible_input_param(sp, &a(REG, 9), 1), "not the low byte");
    assert!(!m.possible_input_param(sp, &a(REG, 0), 8), "bigger than the register");
    assert!(!m.possible_input_param(sp, &a(REG, 0x40), 4));
    assert!(m.possible_input_param(sp, &a(STACK, 8), 4));
    assert!(m.possible_input_param(sp, &a(REG, 0x20), 4), "a float in the low half of f0");
    assert!(!m.possible_input_param(sp, &a(REG, 0x20), 2), "below the float minimum size");
    // the output list accepts any justified piece
    assert!(m.possible_output_param(sp, &a(REG, 0), 4));
    assert!(m.possible_output_param(sp, &a(REG, 1), 1));
    assert!(!m.possible_output_param(sp, &a(REG, 4), 4));

    assert_eq!(m.possible_input_param_with_slot(sp, &a(REG, 8), 4), Some((4, 1)));
    assert_eq!(m.possible_input_param_with_slot(sp, &a(STACK, 8), 4), Some((7, 1)));
    assert_eq!(m.possible_input_param_with_slot(sp, &a(STACK, 8), 8), Some((7, 2)));
    assert_eq!(m.possible_input_param_with_slot(sp, &a(REG, 0x40), 4), None);

    use Containment as C;
    assert_eq!(m.characterize_as_input_param(sp, &a(REG, 0), 4), C::ContainsJustified);
    assert_eq!(m.characterize_as_input_param(sp, &a(REG, 0), 1), C::ContainsJustified);
    assert_eq!(m.characterize_as_input_param(sp, &a(REG, 2), 2), C::ContainsUnjustified);
    assert_eq!(m.characterize_as_input_param(sp, &a(REG, 0), 8), C::ContainedBy);
    assert_eq!(m.characterize_as_input_param(sp, &a(REG, 2), 8), C::ContainedBy, "contains the whole of r1 and r0's tail");
    assert_eq!(m.characterize_as_input_param(sp, &a(REG, 0x40), 4), C::None);
    assert_eq!(m.characterize_as_input_param(sp, &a(RAM, 0), 4), C::None);
    assert_eq!(m.characterize_as_output(sp, &a(REG, 4), 4), C::None);

    assert_eq!(m.biggest_contained_input_param(&a(REG, 0), 8), Some(r(0, 4)));
    assert_eq!(m.biggest_contained_input_param(&a(REG, 0x20), 0x10), Some(r(0x20, 8)));
    assert_eq!(m.biggest_contained_input_param(&a(REG, 2), 4), None, "no whole register inside");
    assert_eq!(m.biggest_contained_input_param(&a(STACK, 0), 200), None, "the stack entry is not an exclusion");
    assert_eq!(m.biggest_contained_output(&a(REG, 0), 8), Some(r(0, 4)));

    assert_eq!(m.unjustified_input_param(sp, &a(REG, 2), 2), Some(r(0, 4)));
    assert_eq!(m.unjustified_input_param(sp, &a(REG, 0), 2), None);
    assert_eq!(m.unjustified_input_param(sp, &a(REG, 0x50), 2), None);
    assert_eq!(m.unjustified_input_param(sp, &a(STACK, 10), 2), Some(VarnodeData::new(STACK, 8, 4)));

    // joining pieces
    assert!(m.check_input_join(sp, &a(STACK, 12), 4, &a(STACK, 8), 4), "adjacent stack slots");
    assert!(!m.check_input_join(sp, &a(STACK, 8), 4, &a(STACK, 12), 4), "wrong order");
    assert!(!m.check_input_join(sp, &a(STACK, 14), 2, &a(STACK, 8), 4), "misaligned");
    assert!(!m.check_input_join(sp, &a(REG, 4), 4, &a(REG, 0), 4), "no entry spans two registers");
    assert!(!m.check_output_join(sp, &a(REG, 4), 4, &a(REG, 0), 4));
    // splitting
    assert!(m.check_input_split(sp, &a(STACK, 4), 8, 4));
    assert!(!m.check_input_split(sp, &a(REG, 0), 4, 2), "the second half is not justified");
    assert!(!m.check_input_split(sp, &a(STACK, 400), 8, 4));
}

// ------------------------------------------------------------------------------------------
// Assigning storage
// ------------------------------------------------------------------------------------------

struct Assigned {
    pieces: Vec<ParameterPieces>,
}

/// Assign storage for `out func(ins...)` under `model` of `arch`.
fn assign(
    arch: &mut Architecture<'_>,
    f: &mut crate::decompiler::core::types::TypeFactory,
    model: &str,
    out: crate::decompiler::core::types::TypeId,
    ins: &[crate::decompiler::core::types::TypeId],
) -> Assigned {
    let id = arch.model_by_name(model).unwrap();
    let proto = PrototypePieces {
        model: Some(id),
        name: "func".into(),
        outtype: out,
        intypes: ins.to_vec(),
        innames: vec![String::new(); ins.len()],
        first_var_arg_slot: -1,
    };
    let mut pieces = Vec::new();
    arch.assign_parameter_storage(id, f, &proto, &mut pieces, false).unwrap();
    Assigned { pieces }
}

impl Assigned {
    /// `(space, offset, size)` of each piece, with `None` for a piece without storage.
    fn storage(&self, f: &crate::decompiler::core::types::TypeFactory) -> Vec<Option<(SpaceId, u64, i32)>> {
        self.pieces
            .iter()
            .map(|p| if p.addr.is_invalid() { None } else { Some((p.addr.space, p.addr.offset, f.get(p.ty.unwrap()).size())) })
            .collect()
    }
}

#[test]
fn assign_register_and_stack_arguments() {
    let toy = std_toy();
    let mut arch = Architecture::from_program(&toy).unwrap();
    let mut f = factory_for(&arch);
    let (int4, float4, void) = (ty(&f, "int4"), ty(&f, "float4"), f.get_type_void().unwrap());
    let int1 = ty(&f, "int1");

    let res = assign(&mut arch, &mut f, "__std", int4, &[int4, float4, int4]);
    assert_eq!(
        res.storage(&f),
        [Some((REG, 0, 4)), Some((REG, 0, 4)), Some((REG, 0x20, 4)), Some((REG, 4, 4))],
        "return in r0; arguments in r0, f0, r1"
    );

    let res = assign(&mut arch, &mut f, "__std", void, &[int1, int4]);
    assert_eq!(res.storage(&f), [None, Some((REG, 0, 1)), Some((REG, 4, 4))]);
    assert_eq!(f.get(res.pieces[0].ty.unwrap()).metatype(), Metatype::Void);

    // six integers: four registers, then two stack slots
    let res = assign(&mut arch, &mut f, "__std", int4, &[int4; 6]);
    assert_eq!(
        res.storage(&f)[1..],
        [
            Some((REG, 0, 4)),
            Some((REG, 4, 4)),
            Some((REG, 8, 4)),
            Some((REG, 0xc, 4)),
            Some((STACK, 4, 4)),
            Some((STACK, 8, 4))
        ]
    );

    // a float that does not fit in the float registers goes to... the general stack (no float
    // entry matches, so the general entries serve): f0 and f1 take two, the third goes to r0
    let res = assign(&mut arch, &mut f, "__std", void, &[float4, float4, float4]);
    assert_eq!(res.storage(&f)[1..], [Some((REG, 0x20, 4)), Some((REG, 0x28, 4)), Some((REG, 0, 4))]);

    // an 8-byte integer: registers are 4 bytes, so it is too big for any; the stack takes it
    let int8 = ty(&f, "int8");
    let res = assign(&mut arch, &mut f, "__std", void, &[int8, int4]);
    assert_eq!(res.storage(&f)[1..], [Some((STACK, 4, 8)), Some((REG, 0, 4))]);
}

#[test]
fn assign_with_rules() {
    let toy = std_toy();
    let mut arch = Architecture::from_program(&toy).unwrap();
    let mut f = factory_for(&arch);
    let (int4, void) = (ty(&f, "int4"), f.get_type_void().unwrap());
    let ptr = f.get_type_pointer(4, int4, 1).unwrap();
    let pair = struct_of(&mut f, "pair", &[("a", int4), ("b", int4)]);
    let triple = struct_of(&mut f, "triple", &[("a", int4), ("b", int4), ("c", int4)]);
    let big = struct_of(&mut f, "big", &[("a", int4), ("b", int4), ("c", int4), ("d", int4), ("e", int4)]);

    // an 8-byte structure is joined from two registers (pieces most significant first); the
    // next argument follows
    let res = assign(&mut arch, &mut f, "__std", void, &[pair, int4]);
    let joined = res.pieces[1].addr;
    assert_eq!(joined.space, arch.spaces().join_space().unwrap());
    let rec = arch.spaces().find_join(joined.offset).unwrap();
    assert_eq!(rec.pieces(), [r(4, 4), r(0, 4)], "most significant first: little endian puts it in the higher register");
    assert_eq!(rec.unified().size, 8);
    assert_eq!(res.pieces[2].addr, a(REG, 8));
    assert_eq!(res.pieces[1].flags, 0);

    // a 12-byte structure matches no rule: it takes the general registers' stack...
    let res = assign(&mut arch, &mut f, "__std", void, &[triple]);
    assert_eq!(res.storage(&f)[1], Some((STACK, 4, 12)));
    // ...and a big structure is passed by pointer, in the next register
    let res = assign(&mut arch, &mut f, "__std", void, &[int4, big]);
    assert_eq!(res.pieces[2].addr, a(REG, 4));
    assert_eq!(res.pieces[2].flags, piece_flags::INDIRECTSTORAGE);
    let ptr_ty = res.pieces[2].ty.unwrap();
    assert_eq!(f.get(ptr_ty).metatype(), Metatype::Ptr);
    assert_eq!(f.get(ptr_ty).as_pointer().unwrap().ptrto, big);

    // a pointer is an ordinary general value
    let res = assign(&mut arch, &mut f, "__std", ptr, &[ptr]);
    assert_eq!(res.storage(&f), [Some((REG, 0, 4)), Some((REG, 0, 4))]);
}

#[test]
fn assign_hidden_return_pointer() {
    let toy = std_toy();
    let mut arch = Architecture::from_program(&toy).unwrap();
    let mut f = factory_for(&arch);
    let int4 = ty(&f, "int4");
    let big = struct_of(&mut f, "big", &[("a", int4), ("b", int4), ("c", int4)]);
    let small = struct_of(&mut f, "small", &[("a", int4), ("b", int4)]);

    // a 12-byte return value comes back through a pointer passed as the first argument; the
    // function then returns the pointer in r0
    let res = assign(&mut arch, &mut f, "__std", big, &[int4]);
    assert_eq!(res.pieces.len(), 3);
    assert_eq!(res.pieces[0].addr, a(REG, 0));
    assert_eq!(res.pieces[0].flags, piece_flags::INDIRECTSTORAGE);
    assert_eq!(f.get(res.pieces[0].ty.unwrap()).metatype(), Metatype::Ptr);
    assert_eq!(res.pieces[1].addr, a(REG, 0), "the hidden pointer is the first argument");
    assert_eq!(res.pieces[1].flags, piece_flags::HIDDENRETPARM);
    assert_eq!(res.pieces[2].addr, a(REG, 4), "the real argument follows it");
    // a smaller structure is an ordinary return value, through the join rule's cousin: no
    // output rule applies, so the general fallback finds no 8-byte register and goes hidden
    let res = assign(&mut arch, &mut f, "__std", small, &[]);
    assert_eq!(res.pieces.len(), 2, "no entry holds 8 bytes, so a hidden pointer is used");
    assert_eq!(res.pieces[0].flags, piece_flags::INDIRECTSTORAGE);
}

#[test]
fn this_pointer_marking() {
    let toy = build(false, false, |e| {
        std_spec(e);
        e.open_element(ELEM_MODELALIAS).unwrap();
        e.write_string(ATTRIB_NAME, "__thiscall").unwrap();
        e.write_string(ATTRIB_PARENT, "__std").unwrap();
        e.close_element(ELEM_MODELALIAS).unwrap();
    });
    let mut arch = Architecture::from_program(&toy).unwrap();
    let mut f = factory_for(&arch);
    let (int4, void) = (ty(&f, "int4"), f.get_type_void().unwrap());
    let ptr = f.get_type_pointer(4, int4, 1).unwrap();
    let res = assign(&mut arch, &mut f, "__thiscall", void, &[ptr, int4]);
    assert_eq!(res.pieces[1].flags & piece_flags::ISTHIS, piece_flags::ISTHIS);
    assert_eq!(res.pieces[2].flags & piece_flags::ISTHIS, 0);
    // the same prototype without a this pointer
    let res = assign(&mut arch, &mut f, "__std", void, &[ptr, int4]);
    assert_eq!(res.pieces[1].flags, 0);
}

#[test]
fn assign_failure_and_ignored_output_errors() {
    // the output has a single 2-byte register and no rules, so nothing wider has storage
    let toy = build(false, false, |e| {
        e.open_element(ELEM_DEFAULT_PROTO).unwrap();
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "tiny").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.open_element(ELEM_INPUT).unwrap();
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
        e.close_element(ELEM_INPUT).unwrap();
        e.open_element(ELEM_OUTPUT).unwrap();
        pentry(e, 1, 2, 0, None, None, Loc::Reg("r0"));
        e.close_element(ELEM_OUTPUT).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
        e.close_element(ELEM_DEFAULT_PROTO).unwrap();
    });
    let mut arch = Architecture::from_program(&toy).unwrap();
    let mut f = factory_for(&arch);
    let (int4, void) = (ty(&f, "int4"), f.get_type_void().unwrap());
    let id = arch.model_by_name("tiny").unwrap();

    // a second argument finds no register
    let proto = PrototypePieces {
        model: Some(id),
        name: "f".into(),
        outtype: void,
        intypes: vec![int4, int4],
        innames: vec![String::new(); 2],
        first_var_arg_slot: -1,
    };
    let mut pieces = Vec::new();
    let err = arch.assign_parameter_storage(id, &mut f, &proto, &mut pieces, false).unwrap_err();
    assert!(matches!(err, CoreError::ParamUnassigned(_)), "{err}");
    assert!(err.to_string().contains("Cannot assign parameter address for int4"), "{err}");

    // an output that cannot be stored is returned through a hidden pointer, which a 2-byte
    // register cannot hold either: an error, tolerated when the output error is ignored
    let int8 = ty(&f, "int8");
    let proto = PrototypePieces { outtype: int8, intypes: vec![], innames: vec![], ..proto };
    let mut pieces = Vec::new();
    let err = arch.assign_parameter_storage(id, &mut f, &proto, &mut pieces, false).unwrap_err();
    assert!(matches!(err, CoreError::ParamUnassigned(_)), "{err}");
    let mut pieces = Vec::new();
    arch.assign_parameter_storage(id, &mut f, &proto, &mut pieces, true).unwrap();
    assert_eq!(pieces.len(), 1);
    assert!(pieces[0].addr.is_invalid());
    assert_eq!(f.get(pieces[0].ty.unwrap()).metatype(), Metatype::Void);
}

// ------------------------------------------------------------------------------------------
// Recovering parameters from trials
// ------------------------------------------------------------------------------------------

fn active_trials(arch: &Architecture<'_>, list: &[(VarnodeData, bool)], subcall: bool) -> ParamActive {
    let mut active = ParamActive::new(subcall);
    for (vn, is_active) in list {
        active.register_trial(arch.spaces(), vn.addr(), vn.size as i32);
        if *is_active {
            let i = active.num_trials() - 1;
            active.trial_mut(i).mark_active();
        }
    }
    active
}

fn used(active: &ParamActive) -> Vec<(u64, i32)> {
    (0..active.num_trials())
        .filter(|&i| active.trial(i).is_used())
        .map(|i| (active.trial(i).address().offset, active.trial(i).size()))
        .collect()
}

#[test]
fn fill_in_input_holes_between_active_trials() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let m = arch.model(arch.default_model().unwrap());
    // r0 and r3 active: r1 and r2 are filled in as holes and everything is used
    let mut active = active_trials(&arch, &[(r(0xc, 4), true), (r(0, 4), true)], false);
    m.derive_input_map(arch.spaces(), &mut active).unwrap();
    // unreferenced trials are added for r1 and r2, and for f0 and f1 too (a group that precedes
    // a group with a trial gets a representative); the float ones come first
    assert_eq!(active.num_trials(), 6);
    assert_eq!(used(&active), [(0, 4), (4, 4), (8, 4), (0xc, 4)], "the integer registers are used, in parameter order");
    let unref: Vec<u64> = (0..6).filter(|&i| active.trial(i).is_unref()).map(|i| active.trial(i).address().offset).collect();
    assert_eq!(unref, [0x20, 0x28, 4, 8]);
    assert!(active.trial(0).slot() == -1 && !active.trial(0).is_used(), "an unreferenced float stays inactive");

    // a float and an integer: separate resource sections
    let mut active = active_trials(&arch, &[(r(0, 4), true), (r(0x20, 4), true)], false);
    m.derive_input_map(arch.spaces(), &mut active).unwrap();
    assert_eq!(used(&active), [(0x20, 4), (0, 4)], "float registers sort first");
}

#[test]
fn fill_in_input_long_inactive_chain() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let m = arch.model(arch.default_model().unwrap());
    // r0 active, then r1-r3 missing: more than two inactive slots in a row, so the stack trial
    // after them cannot be a parameter
    let mut active = active_trials(&arch, &[(r(0, 4), true), (VarnodeData::new(STACK, 4, 4), true)], false);
    m.derive_input_map(arch.spaces(), &mut active).unwrap();
    assert_eq!(used(&active), [(0, 4)]);
    assert_eq!(active.num_trials(), 7, "r1-r3 and f0, f1 were added");
    assert!((0..7).all(|i| !active.trial(i).is_active() || active.trial(i).is_used()));
    let stack_trial = (0..7).find(|&i| active.trial(i).address().space == STACK).unwrap();
    assert!(!active.trial(stack_trial).is_active(), "the stack trial was marked inactive by the chain");

    // with one hole only, the stack argument is a parameter too
    let mut active = active_trials(&arch, &[(r(0, 4), true), (r(8, 4), true)], false);
    m.derive_input_map(arch.spaces(), &mut active).unwrap();
    assert_eq!(used(&active), [(0, 4), (4, 4), (8, 4)]);
}

#[test]
fn fill_in_input_exclusion_groups_and_unmatched_trials() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let m = arch.model(arch.default_model().unwrap());
    // two active trials in one register: the second is definitely not a parameter
    let mut active = active_trials(&arch, &[(r(0, 4), true), (r(0, 2), true), (r(0x40, 4), true)], false);
    m.derive_input_map(arch.spaces(), &mut active).unwrap();
    assert_eq!(used(&active), [(0, 4)]);
    let nouse: Vec<usize> = (0..active.num_trials()).filter(|&i| active.trial(i).is_definitely_not_used()).collect();
    assert_eq!(nouse.len(), 2, "the overlapping trial and the sp trial");

    // no trials: nothing to do
    let mut empty = ParamActive::new(false);
    m.derive_input_map(arch.spaces(), &mut empty).unwrap();
    assert_eq!(empty.num_trials(), 0);
    // the model of a list without entries cannot derive anything
    let toy2 = build(false, false, |e| {
        e.open_element(ELEM_DEFAULT_PROTO).unwrap();
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "empty").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
        e.close_element(ELEM_DEFAULT_PROTO).unwrap();
    });
    let arch2 = Architecture::from_program(&toy2).unwrap();
    let m2 = arch2.model(arch2.default_model().unwrap());
    let mut active = active_trials(&arch2, &[(r(0, 4), true)], false);
    assert!(m2.derive_input_map(arch2.spaces(), &mut active).is_err());
}

#[test]
fn fill_in_output() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let m = arch.model(arch.default_model().unwrap());
    // r0 is the return value; an active r1 cannot be (no output entry holds it)
    let mut active = active_trials(&arch, &[(r(0, 4), true), (r(4, 4), true)], false);
    m.derive_output_map(arch.spaces(), &mut active).unwrap();
    assert_eq!(used(&active), [(0, 4)]);
    assert!(active.trial(1).is_definitely_not_used());

    // a float return value
    let mut active = active_trials(&arch, &[(r(0x20, 4), true)], false);
    m.derive_output_map(arch.spaces(), &mut active).unwrap();
    assert_eq!(used(&active), [(0x20, 4)]);
    assert_eq!(active.trial(0).entry(), Some(0));

    // nothing active: no entry matches
    let mut active = active_trials(&arch, &[(r(0, 4), false)], false);
    m.derive_output_map(arch.spaces(), &mut active).unwrap();
    assert!(used(&active).is_empty());
    assert!(active.trial(0).is_definitely_not_used());
}

#[test]
fn register_strategy_marks_active_trials_used() {
    let toy = build(false, false, |e| {
        e.open_element(ELEM_DEFAULT_PROTO).unwrap();
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "regs").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.write_string(ATTRIB_STRATEGY, "register").unwrap();
        e.open_element(ELEM_INPUT).unwrap();
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r1"));
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r2"));
        e.close_element(ELEM_INPUT).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
        e.close_element(ELEM_DEFAULT_PROTO).unwrap();
    });
    let arch = Architecture::from_program(&toy).unwrap();
    let m = arch.model(arch.default_model().unwrap());
    // r2 and r0 are used, in the order of the model; sp matches no entry; no holes are filled
    let mut active = active_trials(&arch, &[(r(8, 4), true), (r(0, 4), true), (r(0x40, 4), true), (r(4, 4), false)], false);
    m.derive_input_map(arch.spaces(), &mut active).unwrap();
    assert_eq!(active.num_trials(), 4);
    let order: Vec<u64> = (0..4).map(|i| active.trial(i).address().offset).collect();
    assert_eq!(order[..3], [0, 4, 8]);
    assert_eq!(used(&active), [(0, 4), (8, 4)]);
}

#[test]
fn trial_slots_are_adjusted_by_split_and_join() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let sp = arch.spaces();
    let mut active = ParamActive::new(true);
    active.register_trial(sp, a(REG, 0), 8);
    active.register_trial(sp, a(REG, 8), 4);
    assert_eq!(active.trial(0).slot(), 1);
    assert_eq!(active.trial(1).slot(), 2);
    assert!(active.trial(0).is_killed_by_call(), "registers are assumed killed by the call");
    assert_eq!(active.which_trial(sp, &a(REG, 4), 4), Some(0));
    assert_eq!(active.which_trial(sp, &a(REG, 6), 4), Some(0));
    assert_eq!(active.which_trial(sp, &a(REG, 8), 2), Some(1));
    assert_eq!(active.which_trial(sp, &a(REG, 8), 1), None, "as in C++, a one byte range only looks at the first trial");
    assert_eq!(active.which_trial(sp, &a(REG, 0x10), 4), None);
    assert_eq!(active.trial_for_input_varnode(1).address(), &a(REG, 0));
    assert_eq!(active.trial_for_input_varnode(2).address(), &a(REG, 8));

    active.split_trial(sp, 0, 4).unwrap();
    assert_eq!(active.num_trials(), 3);
    assert_eq!((active.trial(0).address().offset, active.trial(0).size(), active.trial(0).slot()), (0, 4, 1));
    assert_eq!((active.trial(1).address().offset, active.trial(1).size(), active.trial(1).slot()), (4, 4, 2));
    assert_eq!(active.trial(2).slot(), 3, "later slots shift up");

    active.join_trial(1, a(REG, 0), 8).unwrap();
    assert_eq!(active.num_trials(), 2);
    assert!(active.trial(0).is_used() && active.trial(0).is_active());
    assert_eq!(active.trial(1).slot(), 2);
    assert!(active.join_trial(1, a(REG, 0), 7).is_err(), "sizes must add up");

    let mut with_placeholder = ParamActive::new(true);
    with_placeholder.set_placeholder_slot();
    with_placeholder.register_trial(sp, a(REG, 0), 4);
    assert!(with_placeholder.split_trial(sp, 0, 2).is_err());
    with_placeholder.free_placeholder_slot();
    assert_eq!(with_placeholder.max_pass(), 0);
    with_placeholder.finish_pass();
    assert_eq!(with_placeholder.num_passes(), 1);

    // trials that are not used are removed, and the slots renumbered
    let mut active = ParamActive::new(false);
    for i in 0..3 {
        active.register_trial(sp, a(REG, i * 4), 4);
    }
    active.trial_mut(0).mark_used();
    active.trial_mut(2).mark_used();
    active.delete_unused_trials();
    assert_eq!(active.num_trials(), 2);
    assert_eq!((active.trial(0).slot(), active.trial(1).slot()), (1, 2));
    assert_eq!(active.trial(1).address(), &a(REG, 8));
    assert!(active.test_shrink(sp, 1, &a(REG, 8), 2));
    assert!(!active.test_shrink(sp, 1, &a(REG, 10), 2));
    active.shrink(1, a(REG, 8), 2);
    assert_eq!(active.trial(1).size(), 2);
}

// ------------------------------------------------------------------------------------------
// Merged models
// ------------------------------------------------------------------------------------------

fn merged_toy() -> Toy {
    build(false, false, |e| {
        std_spec(e);
        // a second convention: integers in r0, r1 then the stack; no floating-point registers
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "__other").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 8).unwrap();
        e.open_element(ELEM_INPUT).unwrap();
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r1"));
        pentry(e, 1, 100, 4, None, None, Loc::Stack(4));
        e.close_element(ELEM_INPUT).unwrap();
        e.open_element(ELEM_OUTPUT).unwrap();
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
        e.close_element(ELEM_OUTPUT).unwrap();
        reg_list(e, ELEM_UNAFFECTED, &["sp"]);
        reg_list(e, ELEM_KILLEDBYCALL, &["r0"]);
        e.close_element(ELEM_PROTOTYPE).unwrap();
        e.open_element(ELEM_RESOLVEPROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "__merged").unwrap();
        for n in ["__std", "__other"] {
            e.open_element(ELEM_MODEL).unwrap();
            e.write_string(ATTRIB_NAME, n).unwrap();
            e.close_element(ELEM_MODEL).unwrap();
        }
        e.close_element(ELEM_RESOLVEPROTOTYPE).unwrap();
        e.open_element(ELEM_EVAL_CURRENT_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "__merged").unwrap();
        e.close_element(ELEM_EVAL_CURRENT_PROTOTYPE).unwrap();
    })
}

#[test]
fn merged_models_fold_and_select() {
    let toy = merged_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let std = arch.model_by_name("__std").unwrap();
    let other = arch.model_by_name("__other").unwrap();
    let merged_id = arch.model_by_name("__merged").unwrap();
    assert_eq!(arch.eval_current_model(), Some(merged_id));
    let merged = arch.model(merged_id);
    assert!(merged.is_merged());
    assert_eq!(merged.num_models(), 2);
    assert_eq!((merged.model(0), merged.model(1), merged.model(2)), (Some(std), Some(other), None));
    assert_eq!(merged.extra_pop(), EXTRAPOP_UNKNOWN, "models disagree on the extrapop");
    assert_eq!(merged.input().kind(), ListKind::Merged);
    assert_eq!(merged.output().kind(), ListKind::StandardOut);
    // every entry of __other is subsumed by an entry of __std
    assert_eq!(merged.input().entries().len(), 7);
    // effects: only what both agree on, including the default return address
    let effects: Vec<(EffectKind, VarnodeData)> = merged.effects().iter().map(|e| (e.kind(), *e.range())).collect();
    assert_eq!(
        effects,
        [
            (EffectKind::KilledByCall, r(0, 4)),
            (EffectKind::Unaffected, r(0x40, 4)),
            (EffectKind::ReturnAddress, VarnodeData::new(STACK, 0, 4)),
        ]
    );
    // a merged list can be queried but not assigned from
    assert!(merged.input().possible_param(arch.spaces(), &a(REG, 8), 4));
    assert!(merged.input().max_delay() >= 1);
    let mut arch2 = Architecture::from_program(&toy).unwrap();
    let mut f = factory_for(&arch2);
    let proto = PrototypePieces {
        model: None,
        name: "f".into(),
        outtype: f.get_type_void().unwrap(),
        intypes: vec![],
        innames: vec![],
        first_var_arg_slot: -1,
    };
    let err = arch2.assign_parameter_storage(merged_id, &mut f, &proto, &mut Vec::new(), false).unwrap_err();
    assert!(err.to_string().contains("resolved"), "{err}");
    let mut active = ParamActive::new(true);
    assert!(merged.input().fill_in_map(arch.spaces(), &mut active).is_err());

    // two integer trials: __other puts them in its first two slots, __std behind two float slots
    let mut active = active_trials(&arch, &[(r(0, 4), true), (r(4, 4), true)], true);
    assert_eq!(merged.select_model(arch.models(), arch.spaces(), &active).unwrap(), other);
    // a float and an integer: only __std has a float register
    active = active_trials(&arch, &[(r(0x20, 4), true), (r(0, 4), true)], true);
    assert_eq!(merged.select_model(arch.models(), arch.spaces(), &active).unwrap(), std);
    // nothing fits either: the cutoff is 500
    active = active_trials(&arch, &[(r(0x40, 4), true)], true);
    assert_eq!(merged.select_model(arch.models(), arch.spaces(), &active).unwrap(), std, "20 < 500: first of equals");

    // models that are not standard cannot be merged
    assert!(arch.model(std).num_models() == 0 && arch.model(std).model(0).is_none());
}

#[test]
fn scoring_penalties() {
    let toy = merged_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let sp = arch.spaces();
    let std = arch.model(arch.model_by_name("__std").unwrap());
    let other = arch.model(arch.model_by_name("__other").unwrap());
    let score = |m: &ProtoModel, trials: &[VarnodeData]| {
        let mut s = ScoreProtoModel::new(true, m, trials.len());
        for t in trials {
            s.add_parameter(sp, &t.addr(), t.size as i32);
        }
        s.do_score();
        (s.score(), s.num_mismatch())
    };
    // consecutive slots from 0: perfect
    assert_eq!(score(other, &[r(0, 4), r(4, 4)]), (0, 0));
    // starting at slot 1: a hole of one slot costs the first penalty
    assert_eq!(score(other, &[r(4, 4)]), (16, 0));
    // __std has two float slots first: two holes cost 16 + 10
    assert_eq!(score(std, &[r(0, 4)]), (26, 0));
    // the same slot twice: a duplicate costs the mismatch penalty
    assert_eq!(score(other, &[r(0, 4), r(0, 2)]), (20, 0));
    // a location that is no parameter at all
    assert_eq!(score(other, &[r(0, 4), r(0x40, 4)]), (20, 1));
    // a hole beyond the fourth slot costs 3 per slot; the stack slot is slot 6 here
    assert_eq!(score(std, &[VarnodeData::new(STACK, 4, 4)]), (16 + 10 + 7 + 5 + 3 + 3, 0));
    let mut s = ScoreProtoModel::new(false, other, 0);
    s.add_parameter(sp, &a(REG, 0), 4);
    s.do_score();
    assert_eq!(s.score(), 0);
}

// ------------------------------------------------------------------------------------------
// Filters and rules
// ------------------------------------------------------------------------------------------

#[test]
fn datatype_and_qualifier_filters() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let mut f = factory_for(&arch);
    let (int4, float8) = (ty(&f, "int4"), ty(&f, "float8"));
    let pair = struct_of(&mut f, "pair", &[("a", int4), ("b", int4)]);
    let m = arch.model(arch.default_model().unwrap());
    let rules = m.input().model_rules();

    // struct sizes=8
    let AssignAction::MultiSlot(_) = rules[0].action() else { panic!("not a join: {:?}", rules[0].action()) };
    assert!(rules[0].can_affect_fillin_output());
    let AssignAction::ConvertToPointer { space } = rules[1].action() else { panic!("not a pointer rule") };
    assert_eq!(*space, Some(STACK));
    assert!(!rules[1].can_affect_fillin_output());
    assert!(!m.output().model_rules()[0].can_affect_fillin_output());

    let size = SizeRestrictedFilter::with_range(4, 0);
    assert!(size.filter_on_size(4) && size.filter_on_size(1000) && !size.filter_on_size(3));
    assert!(SizeRestrictedFilter::new().filter_on_size(12345), "unrestricted");
    let any = DatatypeFilter::SizeRestricted(SizeRestrictedFilter::with_range(5, 8));
    assert!(any.filter(&f, float8) && !any.filter(&f, int4) && any.filter(&f, pair));
    let meta = DatatypeFilter::MetaType { size: SizeRestrictedFilter::with_range(0, 0), meta: Metatype::Float };
    assert!(meta.filter(&f, float8) && !meta.filter(&f, int4));
    // homogeneous aggregates: floats only
    let float4 = ty(&f, "float4");
    let fpair = struct_of(&mut f, "fpair", &[("a", float4), ("b", float4)]);
    let hfa = DatatypeFilter::Homogeneous { size: SizeRestrictedFilter::with_range(0, 0), meta: Metatype::Float, max_primitives: 4 };
    assert!(hfa.filter(&f, fpair));
    assert!(!hfa.filter(&f, pair), "ints");
    assert!(!hfa.filter(&f, float4), "not an aggregate");
    let mixed = struct_of(&mut f, "mixed", &[("a", float4), ("b", int4)]);
    assert!(!hfa.filter(&f, mixed));
    let five = f.get_type_array(5, float4).unwrap();
    assert!(!hfa.filter(&f, five), "more primitives than allowed");

    let proto = PrototypePieces {
        model: None,
        name: "f".into(),
        outtype: float8,
        intypes: vec![int4, pair, float8],
        innames: vec![],
        first_var_arg_slot: 1,
    };
    assert!(QualifierFilter::PositionMatch(1).filter(&f, &proto, 1));
    assert!(!QualifierFilter::PositionMatch(1).filter(&f, &proto, 2));
    let varargs = QualifierFilter::Varargs { first_pos: 0, last_pos: 0 };
    assert!(varargs.filter(&f, &proto, 1) && !varargs.filter(&f, &proto, 2) && !varargs.filter(&f, &proto, 0));
    let no_varargs = PrototypePieces { first_var_arg_slot: -1, ..proto.clone() };
    assert!(!varargs.filter(&f, &no_varargs, 1));
    let at = QualifierFilter::DatatypeMatch { position: 2, type_filter: Box::new(meta.clone()) };
    assert!(at.filter(&f, &proto, 0));
    let at_out = QualifierFilter::DatatypeMatch { position: -1, type_filter: Box::new(meta.clone()) };
    assert!(at_out.filter(&f, &proto, 0));
    let at_far = QualifierFilter::DatatypeMatch { position: 9, type_filter: Box::new(meta) };
    assert!(!at_far.filter(&f, &proto, 0));
    assert!(QualifierFilter::And(vec![QualifierFilter::PositionMatch(1), varargs.clone()]).filter(&f, &proto, 1));
    assert!(!QualifierFilter::And(vec![QualifierFilter::PositionMatch(2), varargs]).filter(&f, &proto, 1));
}

#[test]
fn primitive_extraction() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let mut f = factory_for(&arch);
    let (int4, float4, int1) = (ty(&f, "int4"), ty(&f, "float4"), ty(&f, "int1"));
    let s = struct_of(&mut f, "s", &[("a", int4), ("b", float4)]);
    let p = PrimitiveExtractor::new(&f, s, false, 0, 16);
    assert!(p.is_valid() && p.is_aligned() && !p.contains_holes() && !p.contains_unknown());
    assert_eq!(p.size(), 2);
    assert_eq!((p.get(0).dt, p.get(0).offset, p.get(1).dt, p.get(1).offset), (int4, 0, float4, 4));
    // holes: a char then an int leaves padding
    let padded = struct_of(&mut f, "padded", &[("a", int1), ("b", int4)]);
    let p = PrimitiveExtractor::new(&f, padded, false, 0, 16);
    assert!(p.is_valid() && !p.contains_holes(), "padding for alignment is not a hole");
    // an array is flattened
    let arr = f.get_type_array(3, int4).unwrap();
    let p = PrimitiveExtractor::new(&f, arr, false, 0, 16);
    assert_eq!((p.size(), p.get(2).offset), (3, 8));
    // too many primitives
    assert!(!PrimitiveExtractor::new(&f, arr, false, 0, 2).is_valid());
    // unknown elements are flagged
    let unk = ty(&f, "xunknown4");
    let u = struct_of(&mut f, "u", &[("a", unk)]);
    assert!(PrimitiveExtractor::new(&f, u, false, 0, 4).contains_unknown());
    // unions: refined to the common pieces when allowed, else invalid
    let un = f.get_type_union("un").unwrap();
    let mut fd = vec![
        crate::decompiler::core::types::TypeField::new(0, -1, "i", int4),
        crate::decompiler::core::types::TypeField::new(1, -1, "f", float4),
    ];
    f.assign_raw_union_fields(un, &mut fd).unwrap();
    assert!(!PrimitiveExtractor::new(&f, un, true, 0, 4).is_valid());
    let p = PrimitiveExtractor::new(&f, un, false, 0, 4);
    assert!(p.is_valid());
    // the int and the float overlap exactly: the first (int) is kept, as only a bigger *float* gives way
    assert_eq!(p.size(), 1);
    assert_eq!(f.get(p.get(0).dt).metatype(), Metatype::Int);
    // a void is no primitive
    let void = f.get_type_void().unwrap();
    assert!(!PrimitiveExtractor::new(&f, void, false, 0, 4).is_valid());
}

#[test]
fn space_types_of_the_toy_architecture() {
    let toy = std_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    assert_eq!(arch.spaces().space(STACK).space_type(), SpaceType::SpaceBase);
    assert_eq!(arch.stack_space(), Some(STACK));
}

// ------------------------------------------------------------------------------------------
// Join entries
// ------------------------------------------------------------------------------------------

/// A model whose output may be `r0`, `r1`, or both together as one 8 byte value (a join entry
/// built from `r1` (most significant) and `r0`).
fn joined_output_toy() -> Toy {
    build(false, false, |e| {
        e.open_element(ELEM_DEFAULT_PROTO).unwrap();
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_NAME, "joined").unwrap();
        e.write_signed_integer(ATTRIB_EXTRAPOP, 0).unwrap();
        e.open_element(ELEM_OUTPUT).unwrap();
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r0"));
        pentry(e, 1, 4, 0, None, None, Loc::Reg("r1"));
        e.open_element(ELEM_PENTRY).unwrap();
        e.write_signed_integer(ATTRIB_MINSIZE, 5).unwrap();
        e.write_signed_integer(ATTRIB_MAXSIZE, 8).unwrap();
        e.open_element(ELEM_ADDR).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, 7, "join").unwrap();
        e.write_string(AttributeId::new("piece1", 11), "r1").unwrap();
        e.write_string(AttributeId::new("piece2", 12), "r0").unwrap();
        e.close_element(ELEM_ADDR).unwrap();
        e.close_element(ELEM_PENTRY).unwrap();
        e.close_element(ELEM_OUTPUT).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
        e.close_element(ELEM_DEFAULT_PROTO).unwrap();
    })
}

#[test]
fn join_entries_overlap_the_entries_of_their_pieces() {
    let toy = joined_output_toy();
    let arch = Architecture::from_program(&toy).unwrap();
    let sp = arch.spaces();
    let m = arch.model(arch.default_model().unwrap());
    let out = m.output();
    assert_eq!(out.entries().len(), 3);
    let join = &out.entries()[2];
    assert!(join.is_join() && join.is_overlap() && !join.is_grouped());
    assert_eq!(join.all_groups(), &[0, 1], "the groups of both pieces, sorted");
    assert_eq!(join.group(), 0);
    assert!(join.is_param_check_low() && join.is_param_check_high());
    assert_eq!(out.num_groups(), 2, "an overlapping entry adds no resources");
    let rec = join.join_record().unwrap();
    assert_eq!(rec.pieces(), [r(4, 4), r(0, 4)]);
    assert_eq!(rec.unified().size, 8);

    // the join is exclusive: a value is justified within it by counting the low pieces first
    assert_eq!(join.justified_contain(sp, &a(REG, 0), 4), 0);
    assert_eq!(join.justified_contain(sp, &a(REG, 4), 4), 4);
    assert_eq!(join.justified_contain(sp, &a(REG, 0), 8), -1, "no single piece holds it");
    assert!(join.intersects(&a(REG, 4), 4) && !join.intersects(&a(REG, 8), 4));
    assert!(!join.contained_by(&a(REG, 0), 8), "a join is never contained by one range");
    assert!(join.contains(&out.entries()[0]) && join.contains(&out.entries()[1]));
    assert!(!out.entries()[0].contains(join));
    assert!(out.possible_param(sp, &a(REG, 4), 4));
    assert_eq!(out.find_entry(sp, &a(REG, 4), 4, true), Some(1), "the plain entry comes first");
    assert_eq!(join.container(sp, &a(REG, 5), 2), Some(r(4, 4)));

    // both pieces active: the return value is the whole join, with its pieces at offsets 0 and 4
    let mut active = active_trials(&arch, &[(r(4, 4), true), (r(0, 4), true)], false);
    m.derive_output_map(sp, &mut active).unwrap();
    assert_eq!(used(&active), [(0, 4), (4, 4)]);
    assert_eq!((active.trial(0).entry(), active.trial(0).offset()), (Some(2), 0));
    assert_eq!((active.trial(1).entry(), active.trial(1).offset()), (Some(2), 4));
    // only the low piece: a plain register, not the join
    let mut active = active_trials(&arch, &[(r(0, 4), true)], false);
    m.derive_output_map(sp, &mut active).unwrap();
    assert_eq!((active.trial(0).entry(), active.trial(0).offset()), (Some(0), 0));
    // a high piece formed by a division remainder is not part of the join
    let mut active = active_trials(&arch, &[(r(4, 4), true), (r(0, 4), true)], false);
    active.trial_mut(0).set_rem_formed();
    m.derive_output_map(sp, &mut active).unwrap();
    assert_eq!(used(&active).len(), 1, "{:?}", used(&active));
}
