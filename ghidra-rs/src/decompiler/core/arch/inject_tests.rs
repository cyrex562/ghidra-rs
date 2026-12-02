//! Tests of the injection library and the user-op manager as the architecture builds them:
//! over a toy program with canned specifications, and over the real x86, x86-64 and ARM
//! specifications of the Ghidra distribution (skipped, with a message, without one).

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::arch::{Architecture, DecompilerProgram, ProgramDbDecompilerProgram};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::fspec::CallFixupLibrary;
use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::types::{CoreTypeSet, TypeEnvironment, TypeFactory};
use crate::decompiler::core::userop::{
    userop_flags, UserOpKind, UserOpType, BUILTIN_MEMCPY, BUILTIN_VOLATILE_READ, BUILTIN_VOLATILE_WRITE,
};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::database::ProgramDB;
use crate::program::model::address::Address as ModelAddress;
use crate::program::model::lang::{CompilerSpecID, Language, LanguageID};
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::PackedEncode;
use crate::program::util::default_language_service::DefaultLanguageService;

use super::tests::{toy, Toy, REG, UNIQ};

type Enc = PackedEncode<Vec<u8>>;

const RAM: SpaceId = super::tests::RAM;

fn raw(opc: OpCode, out: Option<VarnodeData>, ins: &[VarnodeData]) -> PcodeOpRaw {
    let mut op = PcodeOpRaw::new(OpBehavior::for_opcode(opc, None).unwrap());
    op.set_output(out);
    for i in ins {
        op.add_input(*i);
    }
    op
}

fn konst(v: u64, size: u32) -> VarnodeData {
    VarnodeData::new(SpaceId::CONSTANT, v, size)
}

fn tmp(off: u64, size: u32) -> VarnodeData {
    VarnodeData::new(UNIQ, off, size)
}

fn param(e: &mut Enc, tag: ElementId, name: &str, size: i64) {
    e.open_element(tag).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.write_signed_integer(ATTRIB_SIZE, size).unwrap();
    e.close_element(tag).unwrap();
}

fn body(e: &mut Enc) {
    e.open_element(ELEM_BODY).unwrap();
    e.write_string(ATTRIB_CONTENT, "never read").unwrap();
    e.close_element(ELEM_BODY).unwrap();
}

// ------------------------------------------------------------------------------------------
// A toy program with the elements that define user ops and injections
// ------------------------------------------------------------------------------------------

fn toy_cspec(e: &mut Enc) {
    e.open_element(ELEM_CALLFIXUP).unwrap();
    e.write_string(ATTRIB_NAME, "alloca").unwrap();
    e.open_element(ELEM_TARGET).unwrap();
    e.write_string(ATTRIB_NAME, "__chkstk").unwrap();
    e.close_element(ELEM_TARGET).unwrap();
    e.open_element(ELEM_PCODE).unwrap();
    body(e);
    e.close_element(ELEM_PCODE).unwrap();
    e.close_element(ELEM_CALLFIXUP).unwrap();

    e.open_element(ELEM_CALLOTHERFIXUP).unwrap();
    e.write_string(ATTRIB_TARGETOP, "setmode").unwrap();
    e.open_element(ELEM_PCODE).unwrap();
    e.write_bool(ATTRIB_INCIDENTALCOPY, true).unwrap();
    param(e, ELEM_INPUT, "newmode", 1);
    body(e);
    e.close_element(ELEM_PCODE).unwrap();
    e.close_element(ELEM_CALLOTHERFIXUP).unwrap();
}

/// A 16:16 segment operation with a `constresolve` register, one jump-assist group, and the two
/// volatile ops with the range they apply to.
fn toy_pspec(e: &mut Enc) {
    e.open_element(ELEM_SEGMENTOP).unwrap();
    e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
    e.write_string(ATTRIB_USEROP, "segop").unwrap();
    e.write_bool(ATTRIB_FARPOINTER, true).unwrap();
    e.open_element(ELEM_PCODE).unwrap();
    param(e, ELEM_INPUT, "base", 2);
    param(e, ELEM_INPUT, "inner", 2);
    param(e, ELEM_OUTPUT, "res", 4);
    body(e);
    e.close_element(ELEM_PCODE).unwrap();
    e.open_element(ELEM_CONSTRESOLVE).unwrap();
    e.open_element(ELEM_VARNODE).unwrap();
    e.write_space_indexed(ATTRIB_SPACE, REG.0 as i32, "register").unwrap();
    e.write_unsigned_integer(ATTRIB_OFFSET, 0x10).unwrap();
    e.write_signed_integer(ATTRIB_SIZE, 2).unwrap();
    e.close_element(ELEM_VARNODE).unwrap();
    e.close_element(ELEM_CONSTRESOLVE).unwrap();
    e.close_element(ELEM_SEGMENTOP).unwrap();

    e.open_element(ELEM_JUMPASSIST).unwrap();
    e.write_string(ATTRIB_NAME, "jmp").unwrap();
    e.open_element(ELEM_ADDR_PCODE).unwrap();
    param(e, ELEM_INPUT, "idx", 4);
    param(e, ELEM_OUTPUT, "addr", 4);
    body(e);
    e.close_element(ELEM_ADDR_PCODE).unwrap();
    e.open_element(ELEM_DEFAULT_PCODE).unwrap();
    param(e, ELEM_OUTPUT, "addr", 4);
    body(e);
    e.close_element(ELEM_DEFAULT_PCODE).unwrap();
    e.close_element(ELEM_JUMPASSIST).unwrap();

    e.open_element(ELEM_VOLATILE).unwrap();
    e.write_string(crate::decompiler::core::userop::ATTRIB_INPUTOP, "vread").unwrap();
    e.write_string(crate::decompiler::core::userop::ATTRIB_OUTPUTOP, "vwrite").unwrap();
    e.write_string(ATTRIB_FORMAT, "functional").unwrap();
    e.open_element(ELEM_RANGE).unwrap();
    e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
    e.write_unsigned_integer(ATTRIB_FIRST, 0xf000).unwrap();
    e.write_unsigned_integer(ATTRIB_LAST, 0xf0ff).unwrap();
    e.close_element(ELEM_RANGE).unwrap();
    e.close_element(ELEM_VOLATILE).unwrap();
}

/// What the program answers for the payloads of the toy specifications.
fn toy_injects(name: &str, kind: InjectKind, ctx: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
    let mut ops = match (name, kind) {
        ("alloca", InjectKind::CallFixup) => vec![raw(OpCode::CpuiCopy, Some(tmp(0x100, 4)), &[konst(0, 4)])],
        ("segop_pcode", InjectKind::ExecutablePcode) => {
            // res = (zext(base) << 16) + zext(inner)
            let (base, inner, res) = (ctx.input_list[0], ctx.input_list[1], ctx.output[0]);
            vec![
                raw(OpCode::CpuiIntZext, Some(tmp(0x100, 4)), &[base]),
                raw(OpCode::CpuiIntLeft, Some(tmp(0x120, 4)), &[tmp(0x100, 4), konst(16, 4)]),
                raw(OpCode::CpuiIntZext, Some(tmp(0x140, 4)), &[inner]),
                raw(OpCode::CpuiIntAdd, Some(res), &[tmp(0x120, 4), tmp(0x140, 4)]),
            ]
        }
        ("bad_pcode", InjectKind::ExecutablePcode) => vec![raw(OpCode::CpuiCall, None, &[konst(0, 4)])],
        _ => return Err(crate::decompiler::core::error::CoreError::low(format!("Could not retrieve injection: {name}"))),
    };
    for (i, op) in ops.iter_mut().enumerate() {
        op.set_seq_num(ctx.base_addr, i as u32);
    }
    Ok(ops)
}

pub(super) fn toy_with_specs() -> Toy {
    let mut t = toy(0x100);
    t.cspec_extra = toy_cspec;
    t.pspec_extra = Some(toy_pspec);
    t.userops = &["setmode", "segop", "jmp"];
    t.injects = toy_injects;
    t
}

#[test]
fn specifications_build_the_injection_library_and_the_user_ops() {
    let program = toy_with_specs();
    let arch = Architecture::from_program(&program).unwrap();
    let lib = arch.inject_library();
    let ops = arch.userops();

    // the processor specification is read first: the segment script, then the jump-assist scripts
    let seg_pcode = lib.payload_id(InjectKind::ExecutablePcode, "segop_pcode").unwrap();
    let jmp_addr = lib.payload_id(InjectKind::ExecutablePcode, "jmp_index2addr").unwrap();
    let jmp_default = lib.payload_id(InjectKind::ExecutablePcode, "jmp_defaultaddr").unwrap();
    assert_eq!((seg_pcode, jmp_addr, jmp_default), (0, 1, 2));
    assert_eq!(lib.payload(seg_pcode).unwrap().source(), "cspec");
    assert_eq!(lib.payload(jmp_addr).unwrap().source(), "jumpassistop");

    // then the compiler specification
    let alloca = lib.payload_id(InjectKind::CallFixup, "alloca").unwrap();
    assert_eq!(lib.payload(alloca).unwrap().source(), "ghidra : compiler spec");
    assert_eq!(lib.call_fixup_name(alloca), "alloca");
    assert_eq!(CallFixupLibrary::call_fixup_id(lib, "alloca").unwrap(), alloca);
    let setmode = lib.payload_id(InjectKind::CallOtherFixup, "setmode").unwrap();
    let payload = lib.payload(setmode).unwrap();
    assert!(payload.is_incidental_copy());
    assert_eq!(payload.source(), "userop");
    assert_eq!((payload.size_input(), payload.input(0).name(), payload.input(0).size()), (1, "newmode", 1));

    // every user-op the program names has a description, the specialized ones replaced theirs
    let op = ops.op(0).unwrap();
    assert_eq!((op.name(), op.op_type(), op.inject_id()), ("setmode", UserOpType::Injected, Some(setmode)));
    let seg = ops.op_by_name("segop").unwrap();
    assert_eq!((seg.index(), seg.op_type()), (1, UserOpType::Segment));
    assert_eq!(ops.op(2).unwrap().op_type(), UserOpType::JumpAssist);
    assert!(ops.op(3).is_none());

    // the segment op: sizes from the script's parameters, the far-pointer flag, the resolve register
    let s = seg.as_segment().unwrap();
    assert_eq!((s.space(), s.base_size(), s.inner_size(), s.inject_id()), (RAM, 2, 2, seg_pcode));
    assert!(s.has_far_pointer_support());
    assert_eq!(s.num_variable_terms(), 2);
    assert_eq!(s.resolve().copied(), Some(VarnodeData::new(REG, 0x10, 2)));
    assert_eq!(arch.segment_op(RAM).map(|s| s.inner_size()), Some(2));
    assert_eq!(arch.userops().num_segment_ops(), RAM.index() + 1);
    assert!(arch.segment_op(UNIQ).is_none());
    // the space with a segment op has near pointers, 2 bytes wide in a 4 byte space
    assert!(arch.spaces().space(RAM).has_near_pointers());
    assert_eq!(arch.spaces().space(RAM).minimum_pointer_size(), 2);

    // the jump assist: no case script, no size script
    let j = ops.op_by_name("jmp").unwrap().as_jump_assist().unwrap();
    assert_eq!((j.index2case(), j.index2addr(), j.default_addr(), j.calc_size()), (None, jmp_addr, jmp_default, None));

    // <volatile>: its ops are the built-ins and its range is kept for the symbol table
    let read = ops.op(BUILTIN_VOLATILE_READ).unwrap();
    let write = ops.op(BUILTIN_VOLATILE_WRITE).unwrap();
    assert_eq!((read.name(), read.op_type(), read.display()), ("vread", UserOpType::VolatileRead, 0));
    assert_eq!((write.name(), write.op_type(), write.display()), ("vwrite", UserOpType::VolatileWrite, 0));
    assert!(arch.volatile_ranges().in_range(&Address::new(RAM, 0xf080), 4));
    assert!(!arch.volatile_ranges().in_range(&Address::new(RAM, 0xf100), 1));
}

#[test]
fn injection_asks_the_program_for_the_payload_p_code() {
    let program = toy_with_specs();
    let arch = Architecture::from_program(&program).unwrap();
    let alloca = arch.inject_library().payload_id(InjectKind::CallFixup, "alloca").unwrap();
    let mut ctx = InjectContext::new();
    ctx.base_addr = Address::new(RAM, 0x1000);
    let ops = arch.inject(alloca, &ctx).unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].opcode(), OpCode::CpuiCopy);
    assert_eq!(ops[0].addr(), Address::new(RAM, 0x1000));

    // a program with no such payload: the C++ message names it
    let setmode = arch.inject_library().payload_id(InjectKind::CallOtherFixup, "setmode").unwrap();
    let err = arch.inject(setmode, &ctx).unwrap_err();
    assert!(err.to_string().contains("Injection error (setmode)"), "{err}");
    assert!(err.to_string().contains("Could not retrieve injection: setmode"), "{err}");
    let err = arch.inject(77, &ctx).unwrap_err();
    assert!(err.to_string().contains("Bad injection id: 77"), "{err}");
}

#[test]
fn a_segment_op_runs_its_script_on_concrete_values() {
    let program = toy_with_specs();
    let arch = Architecture::from_program(&program).unwrap();
    let seg = arch.segment_op(RAM).unwrap();
    let env = arch.executable_env();
    assert_eq!(seg.execute(&[0x1234, 0x0010], arch.inject_library(), &env).unwrap(), 0x1234_0010);
    // evaluation can be repeated; the snippet was built once
    assert_eq!(seg.execute(&[0xffff, 0xffff], arch.inject_library(), &env).unwrap(), 0xffff_ffff);
    // the emulator's hook
    use crate::decompiler::core::emulate::SegmentOps;
    let exec = arch.segment_executor();
    assert_eq!(exec.execute(RAM, 0x0002, 0x0003), Some(0x0002_0003));
    assert_eq!(exec.execute(UNIQ, 0x0002, 0x0003), None); // no segment op in that space

    // the wrong number of inputs
    let err = seg.execute(&[1], arch.inject_library(), &env).unwrap_err();
    assert!(err.to_string().contains("Wrong number of input parameters"), "{err}");
    // the jump-assist scripts have no p-code in this program
    let jmp = arch.userops().op_by_name("jmp").unwrap().as_jump_assist().unwrap();
    assert!(arch.inject_library().evaluate(jmp.index2addr(), &[0], &env).is_err());
    // a call fixup is not a script
    let alloca = arch.inject_library().payload_id(InjectKind::CallFixup, "alloca").unwrap();
    let err = arch.inject_library().evaluate(alloca, &[], &env).unwrap_err();
    assert!(err.to_string().contains("is not an executable script"), "{err}");
}

fn bad_pspec(e: &mut Enc) {
    e.open_element(ELEM_SEGMENTOP).unwrap();
    e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
    e.write_string(ATTRIB_USEROP, "bad").unwrap();
    e.open_element(ELEM_PCODE).unwrap();
    param(e, ELEM_INPUT, "inner", 2);
    param(e, ELEM_OUTPUT, "res", 4);
    body(e);
    e.close_element(ELEM_PCODE).unwrap();
    e.close_element(ELEM_SEGMENTOP).unwrap();
}

#[test]
fn a_script_with_illegal_snippet_code_is_rejected_when_run() {
    let mut program = toy_with_specs();
    program.pspec_extra = Some(bad_pspec);
    program.cspec_extra = nothing;
    program.userops = &["bad"];
    let arch = Architecture::from_program(&program).unwrap();
    let seg = arch.segment_op(RAM);
    // no <constresolve>: the segment op exists but cannot resolve constants
    assert!(seg.is_none());
    let (_, seg) = arch.userops().segment_op(RAM.index()).unwrap();
    assert_eq!((seg.base_size(), seg.inner_size()), (0, 2));
    assert_eq!(seg.num_variable_terms(), 1);
    // CALL is not allowed in a snippet
    let err = seg.execute(&[1], arch.inject_library(), &arch.executable_env()).unwrap_err();
    assert!(err.to_string().contains("Illegal p-code in executable snippet"), "{err}");
}

fn decode_error(pspec: fn(&mut Enc), cspec: fn(&mut Enc), userops: &'static [&'static str]) -> String {
    let mut program = toy(0);
    program.pspec_extra = Some(pspec);
    program.cspec_extra = cspec;
    program.userops = userops;
    Architecture::from_program(&program).err().expect("the specification is wrong").to_string()
}

fn nothing(_: &mut Enc) {}

#[test]
fn malformed_specifications_are_reported_with_the_c_plus_plus_messages() {
    // <callotherfixup> for an op the language does not have
    fn unknown_target(e: &mut Enc) {
        e.open_element(ELEM_CALLOTHERFIXUP).unwrap();
        e.write_string(ATTRIB_TARGETOP, "nosuchop").unwrap();
        e.open_element(ELEM_PCODE).unwrap();
        body(e);
        e.close_element(ELEM_PCODE).unwrap();
        e.close_element(ELEM_CALLOTHERFIXUP).unwrap();
    }
    assert!(decode_error(nothing, unknown_target, &["x"]).contains("Unknown userop name in <callotherfixup>: nosuchop"));

    // the same op fixed up twice: the second finds it no longer unspecialized
    fn twice(e: &mut Enc) {
        for _ in 0..2 {
            toy_cspec_callother(e);
        }
    }
    fn toy_cspec_callother(e: &mut Enc) {
        e.open_element(ELEM_CALLOTHERFIXUP).unwrap();
        e.write_string(ATTRIB_TARGETOP, "x").unwrap();
        e.open_element(ELEM_PCODE).unwrap();
        body(e);
        e.close_element(ELEM_PCODE).unwrap();
        e.close_element(ELEM_CALLOTHERFIXUP).unwrap();
    }
    let msg = decode_error(nothing, twice, &["x"]);
    assert!(msg.contains("Duplicate <callotherfixup>: x"), "{msg}");

    // two call fixups of one name
    fn twice_fixup(e: &mut Enc) {
        for _ in 0..2 {
            e.open_element(ELEM_CALLFIXUP).unwrap();
            e.write_string(ATTRIB_NAME, "f").unwrap();
            e.close_element(ELEM_CALLFIXUP).unwrap();
        }
    }
    assert!(decode_error(nothing, twice_fixup, &[]).contains("Duplicate <callfixup>: f"));

    // a segment op with no <pcode>, then one that declares too many inputs, then no space
    fn no_script(e: &mut Enc) {
        e.open_element(ELEM_SEGMENTOP).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.write_string(ATTRIB_USEROP, "x").unwrap();
        e.close_element(ELEM_SEGMENTOP).unwrap();
    }
    assert!(decode_error(no_script, nothing, &["x"]).contains("Missing <pcode> child in <segmentop> tag"));
    fn many_inputs(e: &mut Enc) {
        e.open_element(ELEM_SEGMENTOP).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.write_string(ATTRIB_USEROP, "x").unwrap();
        e.open_element(ELEM_PCODE).unwrap();
        for n in ["a", "b", "c"] {
            param(e, ELEM_INPUT, n, 2);
        }
        param(e, ELEM_OUTPUT, "r", 4);
        e.close_element(ELEM_PCODE).unwrap();
        e.close_element(ELEM_SEGMENTOP).unwrap();
    }
    assert!(decode_error(many_inputs, nothing, &["x"]).contains("must declare one or two <input> tags"));
    fn no_output(e: &mut Enc) {
        e.open_element(ELEM_SEGMENTOP).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.write_string(ATTRIB_USEROP, "x").unwrap();
        e.open_element(ELEM_PCODE).unwrap();
        param(e, ELEM_INPUT, "a", 2);
        e.close_element(ELEM_PCODE).unwrap();
        e.close_element(ELEM_SEGMENTOP).unwrap();
    }
    assert!(decode_error(no_output, nothing, &["x"]).contains("must declare one <output>"));
    fn no_space(e: &mut Enc) {
        e.open_element(ELEM_SEGMENTOP).unwrap();
        e.write_string(ATTRIB_USEROP, "x").unwrap();
        e.close_element(ELEM_SEGMENTOP).unwrap();
    }
    assert!(decode_error(no_space, nothing, &["x"]).contains("<segmentop> expecting space attribute"));
    fn unknown_userop(e: &mut Enc) {
        e.open_element(ELEM_SEGMENTOP).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.write_string(ATTRIB_USEROP, "nope").unwrap();
        e.close_element(ELEM_SEGMENTOP).unwrap();
    }
    assert!(decode_error(unknown_userop, nothing, &["x"]).contains("<segmentop> unknown userop nope"));

    // a jump assist without its mandatory scripts
    fn jump_no_addr(e: &mut Enc) {
        e.open_element(ELEM_JUMPASSIST).unwrap();
        e.write_string(ATTRIB_NAME, "x").unwrap();
        e.open_element(ELEM_DEFAULT_PCODE).unwrap();
        param(e, ELEM_OUTPUT, "a", 4);
        e.close_element(ELEM_DEFAULT_PCODE).unwrap();
        e.close_element(ELEM_JUMPASSIST).unwrap();
    }
    assert!(decode_error(jump_no_addr, nothing, &["x"]).contains("userop: x is missing <addr_pcode>"));
    fn jump_twice(e: &mut Enc) {
        e.open_element(ELEM_JUMPASSIST).unwrap();
        e.write_string(ATTRIB_NAME, "x").unwrap();
        for _ in 0..2 {
            e.open_element(ELEM_ADDR_PCODE).unwrap();
            param(e, ELEM_OUTPUT, "a", 4);
            e.close_element(ELEM_ADDR_PCODE).unwrap();
        }
        e.close_element(ELEM_JUMPASSIST).unwrap();
    }
    assert!(decode_error(jump_twice, nothing, &["x"]).contains("Too many <addr_pcode> tags"));

    // <volatile> without op names
    fn volatile_unnamed(e: &mut Enc) {
        e.open_element(ELEM_VOLATILE).unwrap();
        e.close_element(ELEM_VOLATILE).unwrap();
    }
    assert!(decode_error(volatile_unnamed, nothing, &[]).contains("Missing inputop/outputop attributes"));
}

#[test]
fn built_in_user_ops_are_made_from_the_architecture_types() {
    let program = toy(0);
    let mut arch = Architecture::from_program(&program).unwrap();
    let mut types = TypeFactory::new(TypeEnvironment::from_spaces(arch.spaces()).unwrap());
    types.setup_sizes();
    types.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let memcpy = arch.register_builtin_userop(BUILTIN_MEMCPY, &mut types).unwrap().clone();
    assert_eq!(memcpy.name(), "builtin_memcpy");
    assert!(matches!(memcpy.kind(), UserOpKind::Datatype(_)));
    assert_eq!(arch.userops().op(BUILTIN_MEMCPY).unwrap().name(), "builtin_memcpy");
    let read = arch.register_builtin_userop(BUILTIN_VOLATILE_READ, &mut types).unwrap();
    assert_eq!((read.name(), read.display()), ("read_volatile", userop_flags::NO_OPERATOR));
}

// ------------------------------------------------------------------------------------------
// The real specifications
// ------------------------------------------------------------------------------------------

fn program_for(test: &str, language: &str, cspec: &str) -> Option<ProgramDB> {
    let dist = require_ghidra_distribution(test)?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let lang = service.get_sleigh_language(&LanguageID::new(language).unwrap()).ok()?;
    let program = ProgramDB::new("t".into(), lang).unwrap();
    program.set_compiler_spec_id(CompilerSpecID::new(Some(cspec)));
    Some(program)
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

fn context_at(base: Address) -> InjectContext {
    let mut ctx = InjectContext::new();
    ctx.base_addr = base;
    ctx
}

#[test]
fn x86_64_windows_call_fixups_expand_to_the_p_code_of_their_source() {
    let Some(program) = program_for("x86_64_windows_call_fixups", "x86:LE:64:default", "windows") else { return };
    // call 0x2000 (e8 rel32 = 0x2000 - 0x1005)
    add_block(&program, ".text", 0x1000, &[0xe8, 0xfb, 0x0f, 0x00, 0x00, 0x90]);
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let lib = arch.inject_library();
    let ram = arch.default_code_space();
    let base = Address::new(ram, 0x1000);

    for name in ["alloca_probe", "guard_dispatch_icall", "security_check_cookie"] {
        assert!(lib.payload_id(InjectKind::CallFixup, name).is_some(), "{name}");
    }
    let mut ctx = context_at(base);
    ctx.call_addr = Address::new(ram, 0x2000);

    // RSP = RSP + 8;
    let alloca = lib.payload_id(InjectKind::CallFixup, "alloca_probe").unwrap();
    let ops = arch.inject(alloca, &ctx).unwrap();
    let rsp = decomp.get_register("RSP").unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].opcode(), OpCode::CpuiIntAdd);
    assert_eq!(ops[0].output().copied(), Some(rsp));
    assert_eq!(ops[0].inputs(), &[rsp, konst(8, 8)]);
    assert_eq!(ops[0].addr(), base);
    assert_eq!(ops[0].seq_num().time(), 0);

    // call [RAX];  -- an indirect call through the register
    let guard = lib.payload_id(InjectKind::CallFixup, "guard_dispatch_icall").unwrap();
    let ops = arch.inject(guard, &ctx).unwrap();
    let rax = decomp.get_register("RAX").unwrap();
    assert_eq!(ops.iter().map(|o| o.opcode()).collect::<Vec<_>>(), [OpCode::CpuiCallind]);
    assert_eq!(ops[0].input(0).space, rax.space);
    assert_eq!(ops[0].input(0).offset, rax.offset);

    // tmpzero:4 = 0;  -- a temporary below the analysis range, in the unique space
    let cookie = lib.payload_id(InjectKind::CallFixup, "security_check_cookie").unwrap();
    let ops = arch.inject(cookie, &ctx).unwrap();
    let unique = arch.spaces().unique_space().unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].opcode(), OpCode::CpuiCopy);
    let out = ops[0].output().unwrap();
    assert_eq!((out.space, out.size), (unique, 4));
    assert!(out.offset >= arch.unique_base() && out.offset < crate::decompiler::core::arch::UniqueLayout::Analysis.offset());
    assert_eq!(ops[0].inputs(), &[konst(0, 4)]);

    // parameters that the payload does not declare
    let mut wrong = ctx.clone();
    wrong.input_list.push(konst(0, 4));
    let err = arch.inject(alloca, &wrong).unwrap_err();
    assert!(err.to_string().contains("different number of parameters"), "{err}");
    // no instruction at the base address
    let err = arch.inject(alloca, &context_at(Address::new(ram, 0x5000))).unwrap_err();
    assert!(err.to_string().contains("instruction not found"), "{err}");
}

#[test]
fn x86_gcc_get_pc_thunk_loads_the_return_address_and_pops_it() {
    let Some(program) = program_for("x86_gcc_get_pc_thunk", "x86:LE:32:default", "gcc") else { return };
    add_block(&program, ".text", 0x1000, &[0xe8, 0xfb, 0x0f, 0x00, 0x00, 0x90]);
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let ram = arch.default_code_space();
    let id = arch.inject_library().payload_id(InjectKind::CallFixup, "get_pc_thunk_bx").unwrap();
    let ops = arch.inject(id, &context_at(Address::new(ram, 0x1000))).unwrap();
    let (esp, ebx) = (decomp.get_register("ESP").unwrap(), decomp.get_register("EBX").unwrap());
    // EBX = * ESP;  ESP = ESP + 4;
    assert_eq!(ops.iter().map(|o| o.opcode()).collect::<Vec<_>>(), [OpCode::CpuiLoad, OpCode::CpuiIntAdd]);
    // LOAD: the space operand is the decompiler's index of ram, 8 bytes wide
    assert_eq!(*ops[0].input(0), konst(ram.0 as u64, 8));
    assert_eq!(*ops[0].input(1), esp);
    assert_eq!(ops[0].output().copied(), Some(ebx));
    assert_eq!(ops[1].output().copied(), Some(esp));
    assert_eq!(ops[1].inputs(), &[esp, konst(4, 4)]);
    assert_eq!(ops[1].seq_num().time(), 1);
}

#[test]
fn arm_call_fixup_with_labels_gets_relative_branches() {
    let Some(program) = program_for("arm_switch8_call_fixup", "ARM:LE:32:v8", "default") else { return };
    add_block(&program, ".text", 0x1000, &[0x1e, 0xff, 0x2f, 0xe1]); // bx lr
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let ram = arch.default_code_space();
    let id = arch.inject_library().payload_id(InjectKind::CallFixup, "switch8_r3").unwrap();
    let ops = arch.inject(id, &context_at(Address::new(ram, 0x1000))).unwrap();
    let codes: Vec<OpCode> = ops.iter().map(|o| o.opcode()).collect();
    eprintln!("switch8_r3: {codes:?}");
    let branches: Vec<usize> = codes.iter().enumerate().filter(|(_, c)| **c == OpCode::CpuiCbranch).map(|(i, _)| i).collect();
    assert_eq!(branches.len(), 2, "{codes:?}");
    // `if (!inbounds) goto <next1>;` skips the three ops that load and extend the byte at lr+r3;
    // `<next1>` is the op after them, which is the second CBRANCH: `if (inbounds) goto <next2>;`
    let first = ops[branches[0]].input(0);
    assert_eq!(first.space, SpaceId::CONSTANT);
    assert_eq!(first.offset, (branches[1] - branches[0]) as u64);
    // `<next2>` is the op after the three that load and extend the byte at lr+r12
    let second = ops[branches[1]].input(0);
    assert_eq!(second.offset, 4);
    assert!(branches[1] + 4 < ops.len());
    // the last op is `goto [pc]`
    assert_eq!(*codes.last().unwrap(), OpCode::CpuiBranchind);
    // every LOAD names ram
    for op in ops.iter().filter(|o| o.opcode() == OpCode::CpuiLoad) {
        assert_eq!(*op.input(0), konst(ram.0 as u64, 8));
    }
    // the ops are numbered in order from the base address
    for (i, op) in ops.iter().enumerate() {
        assert_eq!((op.addr(), op.seq_num().time()), (Address::new(ram, 0x1000), i as u32));
    }
}

#[test]
fn arm_callother_fixup_substitutes_the_parameter_of_the_user_op() {
    let Some(program) = program_for("arm_set_isa_mode", "ARM:LE:32:v8", "default") else { return };
    add_block(&program, ".text", 0x1000, &[0x1e, 0xff, 0x2f, 0xe1]);
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let ram = arch.default_code_space();
    // the user-op named by <callotherfixup targetop="setISAMode"> carries the payload
    let op = arch.userops().op_by_name("setISAMode").expect("setISAMode");
    let UserOpKind::Injected { inject_id } = *op.kind() else { panic!("setISAMode is not injected") };
    let payload = arch.inject_library().payload(inject_id).unwrap();
    assert!(payload.is_incidental_copy());
    assert_eq!((payload.size_input(), payload.input(0).name()), (1, "newTB"));
    assert_eq!(arch.inject_library().call_other_target(inject_id), "setISAMode");

    // r0 = r0;  (the parameter is unused)
    let mut ctx = context_at(Address::new(ram, 0x1000));
    ctx.input_list.push(konst(1, 1));
    let ops = arch.inject(inject_id, &ctx).unwrap();
    let r0 = decomp.get_register("r0").unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].opcode(), OpCode::CpuiCopy);
    assert_eq!((ops[0].output().copied(), ops[0].inputs()), (Some(r0), &[r0][..]));
    // the declared inputs must be passed
    let err = arch.inject(inject_id, &context_at(Address::new(ram, 0x1000))).unwrap_err();
    assert!(err.to_string().contains("different number of parameters"), "{err}");
}

#[test]
fn x86_16_real_mode_segment_op_comes_from_the_processor_specification() {
    let Some(program) = program_for("x86_16_segment_op", "x86:LE:16:Real Mode", "default") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let ram = arch.default_code_space();
    let seg = arch.segment_op(ram).expect("segment op of ram");
    assert_eq!((seg.base_size(), seg.inner_size()), (2, 2));
    assert!(seg.has_far_pointer_support());
    let ds = decomp.get_register("DS").unwrap();
    assert_eq!(seg.resolve().copied(), Some(ds));
    let op = arch.userops().op(seg_index(&arch)).unwrap();
    assert_eq!((op.name(), op.op_type()), ("segment", UserOpType::Segment));
    // the script is (zext(base) << 4) + zext(inner)
    let env = arch.executable_env();
    assert_eq!(seg.execute(&[0x1000, 0x0020], arch.inject_library(), &env).unwrap(), 0x10020);
    assert_eq!(seg.execute(&[0xffff, 0x000f], arch.inject_library(), &env).unwrap(), 0xf_ffff);
    assert!(arch.spaces().space(ram).has_near_pointers());
}

fn seg_index(arch: &Architecture<'_>) -> u32 {
    arch.userops().op_by_name("segment").unwrap().index() as u32
}

#[test]
fn x86_64_user_ops_come_from_the_language_and_answer_the_type_op_queries() {
    let Some(program) = program_for("x86_64_user_ops", "x86:LE:64:default", "gcc") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    // every op the language names has a description; unnamed ones have none
    let mut n = 0;
    while let Some(name) = decomp.user_op_name(n).filter(|name| !name.is_empty()) {
        let op = arch.userops().op(n as u32).unwrap_or_else(|| panic!("no description of user op {n} {name}"));
        assert_eq!((op.name(), op.index()), (name.as_str(), n));
        n += 1;
    }
    assert!(n > 20, "{n}");
    assert!(arch.userops().op_by_name("syscall").is_some());
    // the x86-64 gcc specification fixes up CALLOTHERs: those are injected
    let injected = (0..n).filter(|&i| arch.userops().op(i as u32).unwrap().inject_id().is_some()).count();
    eprintln!("{injected} of {n} user ops are injected");
}
