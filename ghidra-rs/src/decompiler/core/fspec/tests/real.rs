//! The models of the real x86-64 (gcc, windows), AArch64 and ARM specifications, decoded
//! through the [`Architecture`] from the specification the Java model encodes, and storage
//! assignment checked against values derived from those specifications by hand.
//!
//! The specifications are those of Ghidra's own `Processors/*/data/languages/*.cspec`.

use crate::decompiler::core::address::VarnodeData;
use crate::decompiler::core::arch::{Architecture, DecompilerProgram, ProgramDbDecompilerProgram};
use crate::decompiler::core::fspec::*;
use crate::decompiler::core::types::{Metatype, TypeClass};

use super::paramstore::{assign_pieces, check, define, with_model};
use super::program_for;

fn reg(program: &dyn DecompilerProgram, name: &str) -> VarnodeData {
    program.get_register(name).unwrap_or_else(|| panic!("no register {name}"))
}

/// `(class, offset, size, group)` of every entry of a list that is a register.
fn registers(list: &ParamList) -> Vec<(TypeClass, u64, i32, Vec<i32>)> {
    list.entries()
        .iter()
        .filter(|e| !e.is_spacebase())
        .map(|e| (e.type_class(), e.base(), e.size(), e.all_groups().to_vec()))
        .collect()
}

fn effects_of(model: &ProtoModel, kind: EffectKind) -> Vec<VarnodeData> {
    model.effects().iter().filter(|e| e.kind() == kind).map(|e| *e.range()).collect()
}

#[test]
fn x86_64_gcc_models() {
    let Some(program) = program_for("x86_64_gcc_models", "x86:LE:64:default", "gcc") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let names: Vec<&str> = arch.models().iter().map(|m| m.name()).collect();
    assert_eq!(names, ["__stdcall", "MSABI", "syscall", "processEntry", "__thiscall"]);
    let stack = arch.stack_space().unwrap();
    let default = arch.default_model().unwrap();
    assert_eq!(default, arch.model_by_name("__stdcall").unwrap());
    assert_eq!(arch.default_return_addr(), Some(&VarnodeData::new(stack, 0, 8)));

    // System V: eight SSE registers, then RDI RSI RDX RCX R8 R9, then the stack in 8 byte slots
    let m = arch.model(default);
    assert_eq!((m.extra_pop(), m.print_in_decl(), m.has_this_pointer()), (8, false, false));
    let input = m.input();
    assert_eq!((input.kind(), input.entries().len(), input.num_groups()), (ListKind::Standard, 15, 15));
    assert_eq!(input.resource_starts(), &[0, 8, 15]);
    let mut expect = Vec::new();
    for i in 0..8 {
        let r = reg(&decomp, &format!("XMM{i}_Qa"));
        expect.push((TypeClass::Float, r.offset, 8, vec![i]));
    }
    for (i, n) in ["RDI", "RSI", "RDX", "RCX", "R8", "R9"].iter().enumerate() {
        expect.push((TypeClass::General, reg(&decomp, n).offset, 8, vec![8 + i as i32]));
    }
    assert_eq!(registers(input), expect);
    assert!(input.entries()[..8].iter().all(|e| e.min_size() == 4) && input.entries()[8..14].iter().all(|e| e.min_size() == 1));
    let st = input.stack_entry().unwrap();
    assert_eq!((st.space(), st.base(), st.size(), st.align(), st.group()), (stack, 8, 500, 8, 14));
    assert_eq!(input.spacebase(), Some(stack));
    assert_eq!(m.max_input_delay(), 1, "stack parameters are one pass behind");
    // join_dual_class (up to 16 bytes, registers), then everything else on the stack
    assert_eq!(input.model_rules().len(), 2);
    let AssignAction::MultiSlotDual(_) = input.model_rules()[0].action() else { panic!("{:?}", input.model_rules()[0]) };
    let AssignAction::GotoStack { stack_entry } = input.model_rules()[1].action() else { panic!() };
    assert_eq!(*stack_entry, 14);

    let output = m.output();
    assert_eq!(output.entries().len(), 4);
    assert_eq!(
        registers(output).iter().map(|e| (e.0, e.1)).collect::<Vec<_>>(),
        [
            (TypeClass::Float, reg(&decomp, "XMM0_Qa").offset),
            (TypeClass::Float, reg(&decomp, "XMM1_Qa").offset),
            (TypeClass::General, reg(&decomp, "RAX").offset),
            (TypeClass::General, reg(&decomp, "RDX").offset),
        ]
    );
    assert_eq!(output.model_rules().len(), 2);
    let AssignAction::HiddenReturn { ret_code } = output.model_rules()[1].action() else { panic!() };
    assert_eq!(*ret_code, AssignResponse::HiddenRetSpecialReg);
    assert!(m.is_auto_killed_by_call() == false, "the rules can affect the output");

    // effects: RAX RDX XMM0 are destroyed by a call, the callee-saved registers are not, and the
    // return address is on the stack
    let kbc = effects_of(m, EffectKind::KilledByCall);
    assert_eq!(kbc, [reg(&decomp, "RAX"), reg(&decomp, "RDX"), reg(&decomp, "XMM0")]);
    let mut unaff = effects_of(m, EffectKind::Unaffected);
    unaff.sort();
    let mut want: Vec<VarnodeData> = ["RBX", "RSP", "RBP", "R12", "R13", "R14", "R15"].iter().map(|n| reg(&decomp, n)).collect();
    want.sort();
    assert_eq!(unaff, want);
    assert_eq!(effects_of(m, EffectKind::ReturnAddress), [VarnodeData::new(stack, 0, 8)]);
    assert_eq!(m.effects().len(), 11);
    assert_eq!(m.has_effect(arch.spaces(), &reg(&decomp, "RBX").addr(), 8), EffectKind::Unaffected);
    assert_eq!(m.has_effect(arch.spaces(), &reg(&decomp, "EAX").addr(), 4), EffectKind::KilledByCall);
    assert_eq!(m.has_effect(arch.spaces(), &reg(&decomp, "RSI").addr(), 8), EffectKind::Unknown);

    // frame: locals are below the return address, parameters above it
    let local: Vec<_> = m.local_range().iter().collect();
    assert_eq!(local.len(), 1);
    assert_eq!((local[0].space, local[0].first, local[0].last), (stack, u64::MAX - 0x7fff_ffff, u64::MAX));
    let params: Vec<_> = m.param_range().iter().collect();
    assert_eq!((params[0].space, params[0].first, params[0].last), (stack, 8, 507));

    // the Microsoft convention in the same specification: each of four register groups holds a
    // float and a general register of the same position
    let ms = arch.model(arch.model_by_name("MSABI").unwrap());
    assert_eq!(ms.input().entries().len(), 9);
    assert_eq!(ms.input().num_groups(), 5);
    assert_eq!(ms.input().resource_starts(), &[0, 5]);
    let groups: Vec<Vec<i32>> = ms.input().entries().iter().map(|e| e.all_groups().to_vec()).collect();
    assert_eq!(groups, [vec![0], vec![0], vec![1], vec![1], vec![2], vec![2], vec![3], vec![3], vec![4]]);
    assert!(ms.input().entries()[..8].iter().all(|e| e.is_grouped()));
    assert_eq!(ms.input().stack_entry().unwrap().base(), 40, "after 32 bytes of shadow space and the return address");
    assert_eq!(ms.input().model_rules().len(), 2);
    assert!(effects_of(ms, EffectKind::Unaffected).contains(&VarnodeData::new(arch.default_data_space(), 0, 8)));

    // syscall: six registers and no stack
    let sys = arch.model(arch.model_by_name("syscall").unwrap());
    assert_eq!(sys.input().entries().len(), 6);
    assert!(sys.input().stack_entry().is_none());
    assert_eq!(sys.input().spacebase(), None);
    assert_eq!(sys.max_input_delay(), 0);
    let order: Vec<u64> = sys.input().entries().iter().map(|e| e.base()).collect();
    let want: Vec<u64> = ["RDI", "RSI", "RDX", "R10", "R8", "R9"].iter().map(|n| reg(&decomp, n).offset).collect();
    assert_eq!(order, want);

    // processEntry: the return address is in a (fake) register, not on the stack
    let entry = arch.model(arch.model_by_name("processEntry").unwrap());
    assert_eq!(entry.extra_pop(), 0);
    assert_eq!(entry.input().entries().len(), 2);
    assert_eq!(effects_of(entry, EffectKind::ReturnAddress), [reg(&decomp, "RBP")]);

    // the alias
    let this = arch.model(arch.model_by_name("__thiscall").unwrap());
    assert_eq!(this.alias_parent(), Some(default));
    assert!(this.has_this_pointer() && this.print_in_decl());
    assert_eq!(registers(this.input()), registers(input));
    assert_eq!(this.effects(), m.effects());
    assert!(ProtoModel::is_compatible(arch.models(), default, arch.model_by_name("__thiscall").unwrap()));
}

#[test]
fn x86_64_windows_models() {
    let Some(program) = program_for("x86_64_windows_models", "x86:LE:64:default", "windows") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let names: Vec<&str> = arch.models().iter().map(|m| m.name()).collect();
    assert_eq!(names, ["__fastcall", "__thiscall", "__cdecl", "__stdcall"]);
    let stack = arch.stack_space().unwrap();
    let fast_id = arch.default_model().unwrap();
    assert_eq!(arch.model(fast_id).name(), "__fastcall");
    let m = arch.model(fast_id);
    assert_eq!(m.extra_pop(), 8);

    // four groups of (float, general), then the stack after the 32 byte shadow space
    let input = m.input();
    assert_eq!((input.entries().len(), input.num_groups()), (9, 5));
    assert_eq!(input.resource_starts(), &[0, 5]);
    let mut expect = Vec::new();
    for (i, (f, g)) in [("XMM0_Qa", "RCX"), ("XMM1_Qa", "RDX"), ("XMM2_Qa", "R8"), ("XMM3_Qa", "R9")].iter().enumerate() {
        expect.push((TypeClass::Float, reg(&decomp, f).offset, 8, vec![i as i32]));
        expect.push((TypeClass::General, reg(&decomp, g).offset, 8, vec![i as i32]));
    }
    assert_eq!(registers(input), expect);
    let st = input.stack_entry().unwrap();
    assert_eq!((st.base(), st.size(), st.align()), (40, 500, 8));
    assert!(!input.is_this_before_ret_pointer());
    // structures of 3, 5, 6 and 7 bytes are passed by pointer, and so is everything over 8 bytes
    assert_eq!(input.model_rules().len(), 2);
    let AssignAction::ConvertToPointer { space } = input.model_rules()[0].action() else { panic!() };
    assert_eq!(*space, Some(stack));
    let AssignAction::ConvertToPointer { .. } = input.model_rules()[1].action() else { panic!() };
    assert_eq!(registers(m.output()).len(), 2);
    assert_eq!(m.output().model_rules().len(), 1);

    // the shadow space and the area below the stack are the locals
    let local: Vec<_> = m.local_range().iter().collect();
    assert_eq!(local.len(), 2);
    assert_eq!((local[0].first, local[0].last), (8, 39));
    assert_eq!((local[1].first, local[1].last), (0u64.wrapping_sub(1_000_000 - 1), u64::MAX));
    let params: Vec<_> = m.param_range().iter().collect();
    assert_eq!((params[0].first, params[0].last), (40, 539));

    // effects: RAX and XMM0 killed; XMM6-XMM15 and the usual registers kept
    assert_eq!(effects_of(m, EffectKind::KilledByCall), [reg(&decomp, "RAX"), reg(&decomp, "XMM0")]);
    let unaffected = effects_of(m, EffectKind::Unaffected);
    for n in ["RBX", "RBP", "RDI", "RSI", "RSP", "R12", "R15", "DF", "GS_OFFSET", "XMM6", "XMM15"] {
        assert!(unaffected.contains(&reg(&decomp, n)), "{n}");
    }
    assert!(!unaffected.contains(&reg(&decomp, "XMM5")));
    assert_eq!(m.effects().len(), 25);

    // the this-call convention returns... through its own register order
    let this = arch.model(arch.model_by_name("__thiscall").unwrap());
    assert!(this.has_this_pointer() && this.alias_parent().is_none());
    assert!(this.input().is_this_before_ret_pointer());
    assert_eq!(this.input().model_rules().len(), 1);
    // __cdecl and __stdcall are aliases of __fastcall
    for alias in ["__cdecl", "__stdcall"] {
        let id = arch.model_by_name(alias).unwrap();
        assert_eq!(arch.model(id).alias_parent(), Some(fast_id));
        assert!(ProtoModel::is_compatible(arch.models(), fast_id, id));
        assert_eq!(registers(arch.model(id).input()), expect);
    }
}

#[test]
fn x86_64_gcc_assignment() {
    with_model("x86:LE:64:default", "gcc", "__stdcall", |env| {
        // (int, int, float, pointer): rdi, rsi, xmm0, rdx
        check!(env, "void", ["int4", "int4", "float4", "*int4"], "void,EDI,ESI,XMM0:4,RDX");
        // more than six integers go to the stack, in 8 byte slots after the return address
        check!(
            env,
            "void",
            ["int4", "int4", "int4", "int4", "int4", "int4", "int4", "int4"],
            "void,EDI,ESI,EDX,ECX,R8D,R9D,stack8:4,stack10:4"
        );
        check!(env, "int4", ["int8"], "EAX,RDI");
        check!(env, "float8", [], "XMM0:8");
        check!(env, "*int4", [], "RAX");
        define(env, "pair", &[("a", "int4"), ("b", "int4")]);
        define(env, "quad", &[("a", "int8"), ("b", "int8")]);
        // a structure passed by value is split into registers by what its eightbytes hold
        check!(env, "void", ["pair", "int4"], "void,RDI,ESI");
        check!(env, "void", ["quad", "int4"], "void,join RSI RDI,EDX");
        // ...and goes to the stack whole if it does not fit what is left
        check!(env, "void", ["int8", "int8", "int8", "int8", "int8", "quad"], "void,RDI,RSI,RDX,RCX,R8,stack8:16");
        // the stack slot is taken only by the structure: a following argument still uses R9
        check!(env, "void", ["int8", "int8", "int8", "int8", "int8", "quad", "int8"], "void,RDI,RSI,RDX,RCX,R8,stack8:16,R9");
        // a hidden return pointer: more than 16 bytes come back through memory
        define(env, "big", &[("a", "int8"), ("b", "int8"), ("c", "int8")]);
        let pieces = assign_pieces(env, "big", &["int4"]).unwrap();
        assert_eq!(pieces.len(), 3);
        assert_eq!(pieces[0].flags, piece_flags::INDIRECTSTORAGE);
        assert_eq!(pieces[1].flags, piece_flags::HIDDENRETPARM);
    });
}

#[test]
fn x86_64_windows_assignment() {
    with_model("x86:LE:64:default", "windows", "__fastcall", |env| {
        // (int, int, float, pointer): rcx, rdx, xmm2, r9 -- each position owns a register of each class
        check!(env, "void", ["int4", "int4", "float4", "*int4"], "void,ECX,EDX,XMM2:4,R9");
        check!(env, "void", ["float4", "int4"], "void,XMM0:4,EDX");
        check!(env, "void", ["int4", "float8", "int4", "float8"], "void,ECX,XMM1:8,R8D,XMM3:8");
        // the stack starts after 32 bytes of shadow space and the return address
        check!(
            env,
            "void",
            ["int4", "int4", "int4", "int4", "int4", "int4"],
            "void,ECX,EDX,R8D,R9D,stack28:4,stack30:4"
        );
        check!(env, "int4", [], "EAX");
        check!(env, "float4", [], "XMM0:4");
        // a structure of 8 bytes travels in a register; bigger or odd sizes by pointer
        define(env, "s8", &[("a", "int4"), ("b", "int4")]);
        define(env, "s12", &[("a", "int4"), ("b", "int4"), ("c", "int4")]);
        define(env, "s3", &[("a", "int1"), ("b", "int1"), ("c", "int1")]);
        check!(env, "void", ["s8", "int4"], "void,RCX,EDX");
        for (ty, size) in [("s12", 12), ("s3", 3)] {
            let pieces = assign_pieces(env, "void", &[ty, "int4"]).unwrap();
            assert_eq!(pieces[1].addr, reg(env.decomp, "RCX").addr(), "{ty}");
            assert_eq!(pieces[1].flags, piece_flags::INDIRECTSTORAGE, "{ty}");
            let t = env.types.get(pieces[1].ty.unwrap());
            assert_eq!((t.metatype(), t.size()), (Metatype::Ptr, 8), "{ty} ({size} bytes) is passed as a pointer");
            assert_eq!(pieces[2].addr, reg(env.decomp, "RDX").addr(), "{ty}: the next argument is in the next group");
        }
        // 12 bytes cannot be returned in a register: a hidden pointer, passed first, returned in rax
        check!(env, "s12", ["int4"], "RAX,RCX,EDX");
        let pieces = assign_pieces(env, "s12", &["int4"]).unwrap();
        assert_eq!(pieces[0].flags, piece_flags::INDIRECTSTORAGE);
        assert_eq!(pieces[1].flags, piece_flags::HIDDENRETPARM);
    });
}

/// One slot of the Windows x64 convention is two entries of one exclusion group (`XMM0` and `RCX`). When a
/// function reads both, only one of them is a parameter. C++ orders the trials of one group by comparing the
/// entry pointers (`ParamTrial::operator<`), so stock Ghidra's choice follows the heap addresses of the model's
/// entry list and differs between runs and functions (G1 of slice 16: every residual difference of the MinGW PE
/// fixtures is this choice). Here it is the order of the specification: the float entry, which is listed
/// first, wins, and the general-purpose register becomes a local (`in_RCX`).
#[test]
fn x86_64_windows_slot_with_both_registers_used_takes_the_first_entry() {
    let Some(program) = program_for("x86_64_windows_slot_tie", "x86:LE:64:default", "windows") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let m = arch.model(arch.default_model().unwrap());
    let (rcx, xmm0, rdx) = (reg(&decomp, "RCX"), reg(&decomp, "XMM0_Qa"), reg(&decomp, "RDX"));
    for order in [[rcx, xmm0], [xmm0, rcx]] {
        let mut active = ParamActive::new(false);
        for vn in order.iter().chain([&rdx]) {
            active.register_trial(arch.spaces(), vn.addr(), 8);
            let i = active.num_trials() - 1;
            active.trial_mut(i).mark_active();
        }
        m.derive_input_map(arch.spaces(), &mut active).unwrap();
        let used: Vec<u64> = (0..active.num_trials())
            .filter(|&i| active.trial(i).is_used())
            .map(|i| active.trial(i).address().offset)
            .collect();
        assert_eq!(used, [xmm0.offset, rdx.offset], "registered as {order:?}: the first entry of the slot is the parameter");
        let rcx_trial = (0..active.num_trials()).find(|&i| active.trial(i).address().offset == rcx.offset).unwrap();
        assert!(active.trial(rcx_trial).is_definitely_not_used(), "RCX is excluded by XMM0 in the same group");
    }
}

#[test]
fn aarch64_models() {
    let Some(program) = program_for("aarch64_models", "AARCH64:LE:64:v8A", "default") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let names: Vec<&str> = arch.models().iter().map(|m| m.name()).collect();
    assert_eq!(names, ["__cdecl", "__thiscall"]);
    assert_eq!(arch.default_return_addr(), None);
    let stack = arch.stack_space().unwrap();
    let m = arch.model(arch.default_model().unwrap());
    assert_eq!((m.name(), m.extra_pop()), ("__cdecl", 0));

    // x8 hidden return, v0-v7, x0-x7, then the stack in 8 byte slots
    let input = m.input();
    assert_eq!((input.entries().len(), input.num_groups()), (18, 18));
    assert_eq!(input.resource_starts(), &[0, 1, 9, 18]);
    let e = input.entries();
    assert_eq!((e[0].type_class(), e[0].base(), e[0].size(), e[0].min_size()), (TypeClass::HiddenRet, reg(&decomp, "x8").offset, 8, 8));
    for i in 0..8 {
        let v = reg(&decomp, &format!("q{i}"));
        assert_eq!((e[1 + i].type_class(), e[1 + i].base(), e[1 + i].size()), (TypeClass::Float, v.offset, 16));
        let x = reg(&decomp, &format!("x{i}"));
        assert_eq!((e[9 + i].type_class(), e[9 + i].base(), e[9 + i].size()), (TypeClass::General, x.offset, 8));
    }
    let st = input.stack_entry().unwrap();
    assert_eq!((st.space(), st.base(), st.size(), st.align()), (stack, 0, 500, 8));
    // homogeneous float aggregates travel in consecutive vector registers
    let AssignAction::MultiMember(_) = input.model_rules()[0].action() else { panic!("{:?}", input.model_rules()[0]) };
    assert!(matches!(input.model_rules()[0].action(), AssignAction::MultiMember(_)));
    // four vector and two general registers for the output
    assert_eq!(m.output().entries().len(), 6);
    assert_eq!(m.output().entries()[4].base(), reg(&decomp, "x0").offset);
    assert!(effects_of(m, EffectKind::KilledByCall).contains(&reg(&decomp, "x0")));
    assert!(effects_of(m, EffectKind::KilledByCall).contains(&reg(&decomp, "x1")));
    assert!(effects_of(m, EffectKind::Unaffected).contains(&reg(&decomp, "x19")));
    assert_eq!(m.has_effect(arch.spaces(), &reg(&decomp, "x0").addr(), 8), EffectKind::KilledByCall);
    assert_eq!(m.has_effect(arch.spaces(), &reg(&decomp, "x19").addr(), 8), EffectKind::Unaffected);
    assert!(effects_of(m, EffectKind::ReturnAddress).is_empty());

    let this = arch.model(arch.model_by_name("__thiscall").unwrap());
    assert!(this.has_this_pointer());
    assert_eq!(this.alias_parent(), arch.default_model());
}

#[test]
fn arm_models() {
    let Some(program) = program_for("arm_models", "ARM:LE:32:v8", "default") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let names: Vec<&str> = arch.models().iter().map(|m| m.name()).collect();
    assert_eq!(names, ["__stdcall", "__stdcall_softfp", "processEntry", "__thiscall"]);
    let stack = arch.stack_space().unwrap();
    let m = arch.model(arch.default_model().unwrap());
    assert_eq!(m.name(), "__stdcall");

    // hard float: s0-s15 (4 bytes), then r0-r3, then the stack in 4 byte slots
    let input = m.input();
    assert_eq!((input.entries().len(), input.num_groups()), (21, 21));
    assert_eq!(input.resource_starts(), &[0, 16, 21]);
    for i in 0..16 {
        let s = reg(&decomp, &format!("s{i}"));
        let e = &input.entries()[i];
        assert_eq!((e.type_class(), e.base(), e.size()), (TypeClass::Float, s.offset, 4), "s{i}");
    }
    for (i, n) in ["r0", "r1", "r2", "r3"].iter().enumerate() {
        let e = &input.entries()[16 + i];
        assert_eq!((e.type_class(), e.base(), e.size()), (TypeClass::General, reg(&decomp, n).offset, 4));
    }
    let st = input.stack_entry().unwrap();
    assert_eq!((st.space(), st.base(), st.size(), st.align()), (stack, 0, 500, 4));
    // output: s0-s7, r0, r1
    assert_eq!(m.output().entries().len(), 10);
    assert_eq!(m.output().entries()[8].base(), reg(&decomp, "r0").offset);
    // a variadic float goes in general registers (a MetaType rule with a varargs qualifier)
    let first = &input.model_rules()[0];
    assert!(matches!(first.action(), AssignAction::MultiSlot(_)), "{first:?}");

    // soft float: general registers only
    let soft = arch.model(arch.model_by_name("__stdcall_softfp").unwrap());
    assert_eq!((soft.input().entries().len(), soft.input().num_groups()), (5, 5));
    assert_eq!(soft.input().resource_starts(), &[0, 5]);
    assert_eq!(soft.output().entries().len(), 2);
    assert!(soft.print_in_decl());

    let entry = arch.model(arch.model_by_name("processEntry").unwrap());
    assert_eq!(entry.input().entries().len(), 2);
    let this = arch.model(arch.model_by_name("__thiscall").unwrap());
    assert!(this.has_this_pointer());
    assert_eq!(this.alias_parent(), arch.default_model());
}

/// `ARM_v45.cspec` writes the 5 to 8 byte return value as join storage
/// (`<addr space="join" piece1="r1" piece2="r0"/>`), which the packed encoding carries as the
/// special `join` space code: decoding it needs `PackedDecode.readSpace`'s join case.
#[test]
fn arm_v5_join_storage_decodes() {
    let Some(program) = program_for("arm_v5_join_storage_decodes", "ARM:LE:32:v5", "default") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let m = arch.model(arch.default_model().unwrap());
    let output = m.output();
    assert_eq!(output.entries().len(), 2);
    assert!(!output.entries()[0].is_join());
    let join = &output.entries()[1];
    assert!(join.is_join());
    assert_eq!((join.min_size(), join.size()), (5, 8));
    let pieces = join.join_record().expect("a join entry has its record").pieces();
    assert_eq!(pieces.len(), 2);
    assert_eq!((pieces[0].offset, pieces[0].size), (reg(&decomp, "r1").offset, 4));
    assert_eq!((pieces[1].offset, pieces[1].size), (reg(&decomp, "r0").offset, 4));
}

#[test]
fn aarch64_and_arm_assignment() {
    with_model("ARM:LE:32:v8", "default", "__stdcall", |env| {
        // hard float: floats in s registers, integers in r registers, independently
        check!(env, "void", ["int4", "float4", "int4", "float8"], "void,r0,s0,r1,d1");
        check!(env, "void", ["int4", "int4", "int4", "int4", "int4"], "void,r0,r1,r2,r3,stack0:4");
        check!(env, "int4", [], "r0");
        check!(env, "float4", [], "s0");
    });
    with_model("ARM:LE:32:v8", "default", "__stdcall_softfp", |env| {
        // soft float: floating-point values travel in general registers
        check!(env, "void", ["float4", "int4"], "void,r0,r1");
        check!(env, "void", ["float8", "int4"], "void,join r1 r0,r2");
    });
}

/// Every compiler specification of every language of the distribution survives the Java model:
/// restored from its `.cspec` and encoded for the decompiler.
///
/// This is the regression test for `DatatypeMatchFilter.restoreXml`, which used to drop the
/// nested filter of `<datatype_at>` (used by the MIPS specifications) so that encoding failed.
#[test]
fn every_installed_compiler_spec_encodes() {
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
        require_ghidra_distribution, SleighLanguageProvider,
    };
    use crate::program::model::lang::LanguageService;
    use crate::program::util::default_language_service::DefaultLanguageService;
    let Some(dist) = require_ghidra_distribution("every_installed_compiler_spec_encodes") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let mut failures = Vec::new();
    let mut checked = 0;
    for desc in service.get_language_descriptions(true) {
        let lang_id = desc.get_language_id();
        // JVM.cspec and Dalvik_Base.cspec use `<pcode inject=... dynamic="true"/>`, which Ghidra
        // resolves through its Java `PcodeInjectLibrary` implementations; they are not part of
        // this port's compiler-spec model.
        if lang_id.get_id_as_string().starts_with("JVM:") || lang_id.get_id_as_string().starts_with("Dalvik:") {
            continue;
        }
        let Ok(lang) = service.get_sleigh_language(&lang_id) else { continue };
        for spec in desc.get_compatible_compiler_spec_descriptions() {
            let spec_id = spec.get_compiler_spec_id();
            let program = crate::program::database::ProgramDB::new("t".into(), lang.clone()).unwrap();
            program.set_compiler_spec_id(spec_id.clone());
            let Ok(decomp) = ProgramDbDecompilerProgram::new(&program) else { continue };
            checked += 1;
            if let Err(e) = decomp.compiler_spec() {
                failures.push(format!("{} / {}: {e}", lang_id.get_id_as_string(), spec_id.get_id_as_string()));
            }
        }
    }
    assert!(checked > 250, "only {checked} compiler specs were checked");
    assert!(failures.is_empty(), "{} of {checked} compiler specs failed to encode:
{}", failures.len(), failures.join("
"));
}

#[test]
fn mips_architectures_build() {
    for (lang, spec) in [("MIPS:BE:32:default", "default"), ("MIPS:LE:32:default", "default"), ("MIPS:BE:64:default", "default")] {
        let Some(program) = program_for("mips_architectures_build", lang, spec) else { return };
        let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
        let arch = Architecture::from_program(&decomp).unwrap_or_else(|e| panic!("{lang}: {e}"));
        assert!(arch.default_model().is_some(), "{lang} has no default model");
    }
}
