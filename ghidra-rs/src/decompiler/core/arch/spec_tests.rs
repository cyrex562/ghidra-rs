//! Tests of the processor- and compiler-specification elements the architecture reads after the
//! injection library exists: call-mechanism payloads of `<prototype>`, `<volatile>` as the
//! program sends it, `<register_data>` (laned registers) and segment-op constant resolution.
//! A toy program checks the decoding; the real x86, x86-64, AARCH64 and PowerPC specifications of
//! the Ghidra distribution check what the program side sends (skipped, with a message, without
//! one).

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::arch::{Architecture, DecompilerProgram, ProgramDbDecompilerProgram};
use crate::decompiler::core::inject::InjectKind;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::transform::LanedRegister;
use crate::decompiler::core::userop::{UserOpType, BUILTIN_VOLATILE_READ, BUILTIN_VOLATILE_WRITE};
use crate::program::database::ProgramDB;
use crate::program::model::address::Address as ModelAddress;
use crate::program::model::lang::{CompilerSpecID, Language, LanguageID};
use crate::program::model::listing::ProgramContext;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::PackedEncode;
use crate::program::util::default_language_service::DefaultLanguageService;

use super::tests::{toy, Toy, REG, UNIQ};

type Enc = PackedEncode<Vec<u8>>;

const RAM: SpaceId = super::tests::RAM;

fn program_for(test: &str, language: &str, cspec: &str) -> Option<ProgramDB> {
    let dist = require_ghidra_distribution(test)?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let lang = service.get_sleigh_language(&LanguageID::new(language).unwrap()).ok()?;
    let program = ProgramDB::new("t".into(), lang).unwrap();
    program.set_compiler_spec_id(CompilerSpecID::new(Some(cspec)));
    Some(program)
}

// ------------------------------------------------------------------------------------------
// Call-mechanism payloads of <prototype>
// ------------------------------------------------------------------------------------------

fn reg_entry(e: &mut Enc, name: &str) {
    e.open_element(ELEM_PENTRY).unwrap();
    e.write_signed_integer(ATTRIB_MINSIZE, 1).unwrap();
    e.write_signed_integer(ATTRIB_MAXSIZE, 4).unwrap();
    e.open_element(ELEM_REGISTER).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.close_element(ELEM_REGISTER).unwrap();
    e.close_element(ELEM_PENTRY).unwrap();
}

fn inject_element(e: &mut Enc, upon: &str) {
    e.open_element(ELEM_PCODE).unwrap();
    e.write_string(ATTRIB_INJECT, upon).unwrap();
    e.write_bool(ATTRIB_DYNAMIC, true).unwrap();
    e.close_element(ELEM_PCODE).unwrap();
}

fn prototype(e: &mut Enc, name: &str, uponentry: bool, uponreturn: bool) {
    e.open_element(ELEM_PROTOTYPE).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.write_signed_integer(ATTRIB_EXTRAPOP, 4).unwrap();
    e.write_signed_integer(ATTRIB_STACKSHIFT, 4).unwrap();
    e.open_element(ELEM_INPUT).unwrap();
    reg_entry(e, "r0");
    e.close_element(ELEM_INPUT).unwrap();
    e.open_element(ELEM_OUTPUT).unwrap();
    reg_entry(e, "r0");
    e.close_element(ELEM_OUTPUT).unwrap();
    if uponentry {
        inject_element(e, "uponentry");
    }
    if uponreturn {
        inject_element(e, "uponreturn");
    }
    e.close_element(ELEM_PROTOTYPE).unwrap();
}

fn call_mechanism_cspec(e: &mut Enc) {
    e.open_element(ELEM_DEFAULT_PROTO).unwrap();
    prototype(e, "__both", true, true);
    e.close_element(ELEM_DEFAULT_PROTO).unwrap();
    prototype(e, "__entry", true, false);
    prototype(e, "__none", false, false);
    e.open_element(ELEM_MODELALIAS).unwrap();
    e.write_string(ATTRIB_NAME, "__alias").unwrap();
    e.write_string(ATTRIB_PARENT, "__entry").unwrap();
    e.close_element(ELEM_MODELALIAS).unwrap();
}

#[test]
fn prototype_pcode_children_register_call_mechanism_payloads_on_the_model() {
    let mut program = toy(0);
    program.cspec_extra = call_mechanism_cspec;
    let arch = Architecture::from_program(&program).unwrap();
    let lib = arch.inject_library();

    let both = arch.model(arch.model_by_name("__both").unwrap());
    let entry_id = both.inject_upon_entry().expect("upon entry");
    let return_id = both.inject_upon_return().expect("upon return");
    assert_ne!(entry_id, return_id);
    assert_eq!(lib.payload_id(InjectKind::CallMechanism, "__both@@inject_uponentry"), Some(entry_id));
    assert_eq!(lib.payload_id(InjectKind::CallMechanism, "__both@@inject_uponreturn"), Some(return_id));
    assert_eq!(lib.call_mechanism_name(entry_id), "__both@@inject_uponentry");
    let payload = lib.payload(entry_id).unwrap();
    assert_eq!(payload.kind(), InjectKind::CallMechanism);
    assert!(payload.is_dynamic());
    assert_eq!(payload.source(), "Protomodel : __both");

    let only_entry = arch.model(arch.model_by_name("__entry").unwrap());
    assert!(only_entry.inject_upon_entry().is_some());
    assert_eq!(only_entry.inject_upon_return(), None);
    let none = arch.model(arch.model_by_name("__none").unwrap());
    assert_eq!((none.inject_upon_entry(), none.inject_upon_return()), (None, None));
    // an alias is a copy of its parent and shares the parent's payload
    let alias = arch.model(arch.model_by_name("__alias").unwrap());
    assert_eq!(alias.inject_upon_entry(), only_entry.inject_upon_entry());
    // three payloads in all, and the other kinds are untouched
    assert_eq!(lib.len(), 3);
    assert_eq!(lib.payload_id(InjectKind::CallFixup, "__both@@inject_uponentry"), None);
}

#[test]
fn a_prototype_name_used_twice_cannot_register_its_payload_twice() {
    fn twice(e: &mut Enc) {
        e.open_element(ELEM_DEFAULT_PROTO).unwrap();
        prototype(e, "__dup", true, false);
        e.close_element(ELEM_DEFAULT_PROTO).unwrap();
        prototype(e, "__dup", true, false);
    }
    let mut program = toy(0);
    program.cspec_extra = twice;
    // the payload of the second model collides with the first, as in C++ ("Duplicate ...")
    let err = Architecture::from_program(&program).err().expect("duplicate").to_string();
    assert!(err.contains("Duplicate"), "{err}");
}

#[test]
fn powerpc_64_le_abi_returns_through_an_injected_payload() {
    let Some(program) = program_for("powerpc_64_le_uponreturn", "PowerPC:LE:64:default", "default") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let model = arch.model(arch.default_model().expect("default model"));
    let id = model.inject_upon_return().expect("the ppc64 ABI injects at return");
    assert_eq!(model.inject_upon_entry(), None);
    let lib = arch.inject_library();
    let name = lib.call_mechanism_name(id);
    assert_eq!(name, format!("{}@@inject_uponreturn", model.name()));
    assert_eq!(lib.payload(id).unwrap().kind(), InjectKind::CallMechanism);
}

#[test]
fn hcs12x_models_carry_their_call_mechanism_payloads() {
    let Some(program) = program_for("hcs12x_call_mechanism", "HCS12:BE:24:HCS12X", "default") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let with_entry: Vec<_> = arch.models().iter().filter(|m| m.inject_upon_entry().is_some()).collect();
    assert!(!with_entry.is_empty(), "no model of HCS12X has an upon-entry payload");
    for m in with_entry {
        let id = m.inject_upon_entry().unwrap();
        assert_eq!(arch.inject_library().call_mechanism_name(id), format!("{}@@inject_uponentry", m.name()));
    }
}

// ------------------------------------------------------------------------------------------
// <register_data>
// ------------------------------------------------------------------------------------------

fn register_data_pspec(e: &mut Enc) {
    e.open_element(ELEM_REGISTER_DATA).unwrap();
    for (name, sizes, volatile) in [
        ("v0", Some("1,2,4"), false),
        ("v1", Some("8"), false),
        ("w0", Some("4,0x10"), false),
        ("plain", None, false),
        ("flags", None, true),
        ("both", Some("2"), true),
    ] {
        e.open_element(ELEM_REGISTER).unwrap();
        e.write_string(ATTRIB_NAME, name).unwrap();
        if let Some(s) = sizes {
            e.write_string(super::ATTRIB_VECTOR_LANE_SIZES, s).unwrap();
        }
        if volatile {
            e.write_bool(ATTRIB_VOLATILE, true).unwrap();
        }
        e.close_element(ELEM_REGISTER).unwrap();
    }
    e.close_element(ELEM_REGISTER_DATA).unwrap();
}

fn laned_toy() -> Toy {
    let mut t = toy(0);
    t.pspec_extra = Some(register_data_pspec);
    t.registers.extend([
        ("v0", VarnodeData::new(REG, 0x100, 16)),
        ("v1", VarnodeData::new(REG, 0x110, 16)),
        ("w0", VarnodeData::new(REG, 0x120, 32)),
        ("plain", VarnodeData::new(REG, 0x140, 4)),
        ("flags", VarnodeData::new(REG, 0x150, 4)),
        ("both", VarnodeData::new(REG, 0x160, 8)),
    ]);
    t
}

#[test]
fn register_data_builds_one_laned_record_per_register_size() {
    let program = laned_toy();
    let arch = Architecture::from_program(&program).unwrap();
    // 16 bytes: the union of "1,2,4" and "8"; 32 bytes: "4,0x10"; 8 bytes: "2" (the volatile one)
    assert_eq!(
        arch.laned_registers(),
        &[
            LanedRegister::new(8, 1 << 2),
            LanedRegister::new(16, (1 << 1) | (1 << 2) | (1 << 4) | (1 << 8)),
            LanedRegister::new(32, (1 << 4) | (1 << 16)),
        ]
    );
    assert_eq!(arch.minimum_laned_register_size(), 8);
    let here = Address::new(REG, 0x100);
    let sizes: Vec<i32> = arch.laned_register(&here, 16).unwrap().iter().collect();
    assert_eq!(sizes, [1, 2, 4, 8]);
    assert!(arch.laned_register(&here, 32).unwrap().allowed_lane(16));
    assert!(arch.laned_register(&here, 4).is_none());
    assert!(arch.laned_register(&here, 64).is_none());
    // a volatile register joins the volatile ranges; one that is only laned does not
    assert!(arch.volatile_ranges().in_range(&Address::new(REG, 0x150), 4));
    assert!(arch.volatile_ranges().in_range(&Address::new(REG, 0x167), 1));
    assert!(!arch.volatile_ranges().in_range(&Address::new(REG, 0x100), 1));
}

#[test]
fn an_architecture_without_register_data_has_no_laned_registers() {
    let program = toy(0);
    let arch = Architecture::from_program(&program).unwrap();
    assert!(arch.laned_registers().is_empty());
    assert_eq!(arch.minimum_laned_register_size(), -1);
    assert!(arch.laned_register(&Address::new(REG, 0), 16).is_none());
}

#[test]
fn register_data_with_a_bad_lane_size_or_unknown_register_is_an_error() {
    fn bad_size(e: &mut Enc) {
        e.open_element(ELEM_REGISTER_DATA).unwrap();
        e.open_element(ELEM_REGISTER).unwrap();
        e.write_string(ATTRIB_NAME, "v0").unwrap();
        e.write_string(super::ATTRIB_VECTOR_LANE_SIZES, "1,17").unwrap();
        e.close_element(ELEM_REGISTER).unwrap();
        e.close_element(ELEM_REGISTER_DATA).unwrap();
    }
    fn unknown(e: &mut Enc) {
        e.open_element(ELEM_REGISTER_DATA).unwrap();
        e.open_element(ELEM_REGISTER).unwrap();
        e.write_string(ATTRIB_NAME, "nosuch").unwrap();
        e.write_string(super::ATTRIB_VECTOR_LANE_SIZES, "1").unwrap();
        e.close_element(ELEM_REGISTER).unwrap();
        e.close_element(ELEM_REGISTER_DATA).unwrap();
    }
    for (pspec, message) in [(bad_size as fn(&mut Enc), "Bad lane size: 17"), (unknown, "Unknown register name: nosuch")] {
        let mut t = laned_toy();
        t.pspec_extra = Some(pspec);
        let err = Architecture::from_program(&t).err().expect("error").to_string();
        assert!(err.contains(message), "{err}");
    }
}

#[test]
fn x86_64_vector_registers_are_laned() {
    let Some(program) = program_for("x86_64_laned_registers", "x86:LE:64:default", "gcc") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    // XMM, YMM and ZMM: 16, 32 and 64 bytes, each splittable into 1, 2, 4 or 8 byte lanes
    let all = (1 << 1) | (1 << 2) | (1 << 4) | (1 << 8);
    assert_eq!(
        arch.laned_registers(),
        &[LanedRegister::new(16, all), LanedRegister::new(32, all), LanedRegister::new(64, all)]
    );
    assert_eq!(arch.minimum_laned_register_size(), 16);
    let xmm0 = decomp.get_register("XMM0").unwrap();
    assert_eq!(xmm0.size, 16);
    let record = arch.laned_register(&Address::new(xmm0.space, xmm0.offset), xmm0.size as i32).unwrap();
    assert_eq!(record.iter().collect::<Vec<_>>(), [1, 2, 4, 8]);
    assert!(arch.laned_register(&Address::new(xmm0.space, xmm0.offset), 8).is_none());
}

#[test]
fn volatile_registers_are_entered_into_the_property_database() {
    use crate::decompiler::core::database::Database;
    use crate::decompiler::core::ir::varnode_flags as vf;
    let program = laned_toy();
    let arch = Architecture::from_program(&program).unwrap();
    let mut db = Database::new(false);
    arch.fill_in_volatile(&mut db);
    // `decodeRegisterData` marks `flags` (0x150..0x153) and `both` (0x160..0x167) volatile
    assert_ne!(db.get_property(&Address::new(REG, 0x150)) & vf::VOLATIL, 0);
    assert_ne!(db.get_property(&Address::new(REG, 0x167)) & vf::VOLATIL, 0);
    assert_eq!(db.get_property(&Address::new(REG, 0x100)) & vf::VOLATIL, 0);
    assert_eq!(db.get_property(&Address::new(REG, 0x168)) & vf::VOLATIL, 0);
}

#[test]
fn aarch64_sends_volatile_registers_ops_and_lane_sizes() {
    let Some(program) = program_for("aarch64_pspec_volatile_and_lanes", "AARCH64:LE:64:v8A", "default") else { return };
    let language = std::sync::Arc::clone(program.get_language());
    let data = language.pspec_decompiler_data();
    let ops = data.volatile_ops().expect("AARCH64.pspec has <volatile>");
    assert_eq!((ops.input_op.as_str(), ops.output_op.as_str(), ops.format.as_deref()), ("cRead", "cWrite", None));
    assert_eq!(data.volatile_ranges().len(), 1);
    assert!(data.register_data().iter().any(|r| r.name == "q0" && r.lane_sizes.as_deref() == Some("1,2,4,8")));

    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    // <volatile>: the two ops the decompiler names its volatile accesses with, and the range
    let read = arch.userops().op(BUILTIN_VOLATILE_READ).unwrap();
    let write = arch.userops().op(BUILTIN_VOLATILE_WRITE).unwrap();
    assert_eq!((read.name(), read.op_type()), ("cRead", UserOpType::VolatileRead));
    assert_eq!((write.name(), write.op_type()), ("cWrite", UserOpType::VolatileWrite));
    let register = arch.spaces().space_by_name("register").unwrap();
    let (first, last) = (Address::new(register, 0x1000), Address::new(register, 0x2fff));
    assert!(arch.volatile_ranges().in_range(&first, 1) && arch.volatile_ranges().in_range(&last, 1));
    assert!(!arch.volatile_ranges().in_range(&Address::new(register, 0x3000), 1));
    // the volatile ranges the decompiler holds are the pspec's, not the language's symbols
    assert_eq!(arch.volatile_ranges().iter().count(), 1);

    // q registers are 16 bytes, SVE z registers as wide as the language makes them
    let q0 = decomp.get_register("q0").unwrap();
    let z0 = decomp.get_register("z0").unwrap();
    assert_eq!(q0.size, 16);
    let all = (1 << 1) | (1 << 2) | (1 << 4) | (1 << 8);
    assert_eq!(arch.minimum_laned_register_size(), 16);
    assert_eq!(arch.laned_register(&Address::new(register, 0), 16), Some(&LanedRegister::new(16, all)));
    assert_eq!(arch.laned_register(&Address::new(register, 0), z0.size as i32), Some(&LanedRegister::new(z0.size as i32, all)));
}

#[test]
fn aarch64_prefers_to_split_its_vector_registers_in_half() {
    let Some(program) = program_for("aarch64_cspec_prefersplit", "AARCH64:LE:64:v8A", "default") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    // AARCH64.cspec: <prefersplit style="inhalf"> q0 ... q30, each 16 bytes
    let records = arch.split_records();
    assert_eq!(records.len(), 31, "q0 through q30");
    for n in 0..31 {
        let q = decomp.get_register(&format!("q{n}")).unwrap();
        let r = records.iter().find(|r| r.storage == q).unwrap_or_else(|| panic!("no record for q{n}"));
        assert_eq!((r.storage.size, r.splitoffset), (16, 8), "q{n}");
    }
    assert!(records.windows(2).all(|w| w[0].order(&w[1]).is_lt()), "sorted for findRecord");
}

#[test]
fn a_language_without_prefersplit_has_no_split_records() {
    let Some(program) = program_for("x86_64_no_prefersplit", "x86:LE:64:default", "gcc") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    assert!(Architecture::from_program(&decomp).unwrap().split_records().is_empty());
}

#[test]
fn a_language_without_volatile_sends_no_volatile_ops() {
    let Some(program) = program_for("x86_64_no_pspec_volatile", "x86:LE:64:default", "gcc") else { return };
    let language = std::sync::Arc::clone(program.get_language());
    assert!(language.pspec_decompiler_data().volatile_ops().is_none());
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    assert!(arch.userops().op(BUILTIN_VOLATILE_READ).is_none());
    assert!(arch.volatile_ranges().iter().next().is_none());
}

// ------------------------------------------------------------------------------------------
// Segment constants (SegmentedResolver)
// ------------------------------------------------------------------------------------------

/// The toy of `inject_tests`: a 16:16 segment op in `ram` whose script is `(base << 16) + inner`,
/// with a constresolve register that is never tracked.
fn segmented_toy() -> Toy {
    super::inject_tests::toy_with_specs()
}

#[test]
fn far_constants_split_into_segment_and_offset_before_the_segment_op_runs() {
    let program = segmented_toy();
    let arch = Architecture::from_program(&program).unwrap();
    let point = Address::new(RAM, 0x40);
    // size -1 (known to be a full encoding) and a size wider than the inner size are far pointers
    for sz in [-1, 4] {
        let r = arch.resolve_constant(RAM, 0x1234_0010, sz, &point).unwrap();
        assert_eq!((r.address, r.full_encoding), (Address::new(RAM, 0x1234_0010), 0x1234_0010), "size {sz}");
    }
    // only the low 16 bits are the offset, only the next 16 the segment
    let r = arch.resolve_constant(RAM, 0xabcd_1234_5678, -1, &point).unwrap();
    assert_eq!((r.address, r.full_encoding), (Address::new(RAM, 0x1234_5678), 0xabcd_1234_5678));
}

#[test]
fn near_constants_take_their_segment_from_the_tracked_register() {
    let program = segmented_toy();
    let arch = Architecture::from_program(&program).unwrap();
    let point = Address::new(RAM, 0x40);
    // the toy tracks nothing, so the segment register reads 0
    let r = arch.resolve_constant(RAM, 0x20, 2, &point).unwrap();
    assert_eq!((r.address, r.full_encoding), (Address::new(RAM, 0x20), 0x20));
    let r = arch.resolve_constant(RAM, 0xbeef, 0, &point).unwrap();
    assert_eq!((r.address, r.full_encoding), (Address::new(RAM, 0xbeef), 0xbeef));
}

#[test]
fn spaces_without_a_segment_op_use_the_default_resolution() {
    let program = segmented_toy();
    let arch = Architecture::from_program(&program).unwrap();
    let point = Address::new(RAM, 0x40);
    let r = arch.resolve_constant(UNIQ, 0x18, 4, &point).unwrap();
    let default = arch.spaces().resolve_constant(UNIQ, 0x18, 4, &point);
    assert_eq!((r.address, r.full_encoding), (default.address, default.full_encoding));
    assert_eq!(r.address, Address::new(UNIQ, 0x18));
}

#[test]
fn x86_real_mode_pointers_resolve_through_the_segment_register() {
    let Some(program) = program_for("x86_16_resolve_constant", "x86:LE:16:Real Mode", "default") else { return };
    let space = Language::get_default_space(&**program.get_language());
    {
        let memory = program.get_memory();
        let mut memory = memory.write().unwrap();
        memory
            .create_initialized_block(".text", &ModelAddress::new(space.clone(), 0x2000), Some(&mut &[0x90u8; 16][..]), 16, None, false)
            .unwrap();
    }
    let mut context = program.program_context_handle();
    let ds = context.get_register("DS").expect("DS");
    context
        .set_value(&ds, &ModelAddress::new(space.clone(), 0x2000), &ModelAddress::new(space, 0x2007), Some(0x1000))
        .unwrap();
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let ram = arch.default_code_space();

    // a 2-byte constant is a near pointer: DS:0x20 where DS is tracked as 0x1000
    let r = arch.resolve_constant(ram, 0x20, 2, &Address::new(ram, 0x2004)).unwrap();
    assert_eq!((r.address, r.full_encoding), (Address::new(ram, 0x10020), 0x1000_0020));
    // outside the tracked range DS is 0
    let r = arch.resolve_constant(ram, 0x20, 2, &Address::new(ram, 0x2008)).unwrap();
    assert_eq!((r.address, r.full_encoding), (Address::new(ram, 0x20), 0x20));
    // a 4-byte constant is a far pointer segment:offset
    let r = arch.resolve_constant(ram, 0x1000_0020, 4, &Address::new(ram, 0x2004)).unwrap();
    assert_eq!((r.address, r.full_encoding), (Address::new(ram, 0x10020), 0x1000_0020));
    // the register space has no segment op
    let register = arch.spaces().space_by_name("register").unwrap();
    let r = arch.resolve_constant(register, 8, 4, &Address::new(ram, 0)).unwrap();
    assert_eq!(r.address, Address::new(register, 8));
}
