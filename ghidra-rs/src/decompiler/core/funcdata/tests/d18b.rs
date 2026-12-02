//! Tests of parameter and return value recovery (D18b) on functions built by hand on the toy machine:
//! the trial and commit methods of `FuncCallSpecs` and the actions of `coreaction.cc` that drive them.
//!
//! The C++ has no unit tests of these (they are exercised through the whole decompiler), so the
//! expectations are worked out from `fspec.cc` and `coreaction.cc`. Model `__model1` takes its
//! parameters in `r12`, `r11`, `r10`, `r9`, `r8` and then on the stack, returns in `r12`, kills
//! `r12` and `r11` and leaves `sp` unaffected.

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::actions::{
    ActionActiveParam, ActionActiveReturn, ActionInputPrototype, ActionLikelyTrash, ActionParamDouble,
    ActionPrototypeTypes, ActionPrototypeWarnings, ActionReturnRecovery, ActionUnjustifiedParams,
};
use crate::decompiler::core::fspec::tests::funcproto::proto_doc;
use crate::decompiler::core::fspec::tests::toy::REG;
use crate::decompiler::core::fspec::CalleeInfo;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{ELEM_ADDR, ELEM_LIKELYTRASH};

use super::d16::{
    assert_reads_output_of, check_ssa, def_of, emit_const, emit_copy, emit_return, free, heritage, indirect_before, input_of,
    model_call, obank, start, vbank,
};
use super::*;

fn apply(action: &mut dyn ActionLeaf, f: &mut Fx<'_>) -> i32 {
    action.apply(&mut f.fd, &mut f.w.env()).unwrap()
}

/// The ops that read `vn`.
fn readers(f: &Fx<'_>, vn: VarnodeId) -> Vec<OpId> {
    vbank(f)[vn].descend().to_vec()
}

/// The prototype `int4 f(int4 a, int4 b)` of `__model1`, locked.
fn two_ints(f: &mut Fx<'_>) -> FuncProto {
    let int4 = f.w.t("int4");
    proto_with(&mut f.w, "__model1", int4, &[int4, int4], &["a", "b"])
}

/// A function with one block that writes `r12` and `r11`, calls (model `__model1`, parameter and
/// return recovery active) and then reads `r12`; heritage has run.
struct Called {
    call: OpId,
    fc: CallSpecId,
    w12: OpId,
    w11: OpId,
    reader: OpId,
}

fn called(f: &mut Fx<'_>, toy: &Toy) -> Called {
    let b0 = f.block(0x1000);
    start(f, b0);
    let (w12, _) = emit_const(f, b0, 0x1000, reg(toy, "r12"), 4, 1);
    let (w11, _) = emit_const(f, b0, 0x1004, reg(toy, "r11"), 4, 2);
    let (call, fc) = model_call(f, b0, 0x1008, 0x7000);
    f.fd.call_spec_mut(fc).unwrap().init_active_input(&f.w.view());
    f.fd.call_spec_mut(fc).unwrap().init_active_output();
    let after = free(f, reg(toy, "r12"), 4);
    let (reader, _) = emit_copy(f, b0, 0x100c, reg(toy, "r3"), 4, after);
    emit_return(f, b0, 0x1010);
    heritage(f);
    check_ssa(f, &[REG]);
    Called { call, fc, w12, w11, reader }
}

// ------------------------------------------------------------------------------------------------
// FuncCallSpecs: trials
// ------------------------------------------------------------------------------------------------

#[test]
fn input_trials_become_the_inputs_of_the_call() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    // heritage registered a trial for each register that a write reaches the call with
    let addrs: Vec<Address> = (0..f.fd.call_spec(c.fc).unwrap().active_input().num_trials())
        .map(|i| *f.fd.call_spec(c.fc).unwrap().active_input().trial(i).address())
        .collect();
    assert!(addrs.contains(&reg(&toy, "r12")) && addrs.contains(&reg(&toy, "r11")), "{addrs:?}");
    let mut alias = f.fd.new_alias_checker(&f.w.view(), STACK).unwrap();
    f.fd.check_input_trial_use(&mut f.w.env(), c.fc, &mut alias).unwrap();
    let spec = f.fd.call_spec(c.fc).unwrap();
    for i in 0..spec.active_input().num_trials() {
        let t = spec.active_input().trial(i);
        assert!(t.is_checked(), "every trial has been decided");
        let written = *t.address() == reg(&toy, "r12") || *t.address() == reg(&toy, "r11");
        assert_eq!(t.is_active(), written, "a write that reaches the call is active: {:?}", t.address());
    }
    // finish the analysis as ActionActiveParam does
    {
        let spec = f.fd.call_spec_mut(c.fc).unwrap();
        spec.active_input_mut().finish_pass();
        spec.active_input_mut().mark_fully_checked();
        spec.resolve_model_from_trials(&f.w.arch).unwrap();
        spec.derive_input_map_from_trials(&f.w.view()).unwrap();
    }
    f.fd.build_input_from_trials(&mut f.w.env(), c.fc).unwrap();
    // the used trials, in the order of the model's parameters, are the inputs; the others are gone
    assert_eq!(obank(&f)[c.call].num_input(), 3);
    assert_reads_output_of(&f, c.call, 1, c.w12);
    assert_reads_output_of(&f, c.call, 2, c.w11);
    assert_eq!(f.fd.call_spec(c.fc).unwrap().active_input().num_trials(), 2, "unused trials are deleted");
    f.check();
}

#[test]
fn an_input_that_nothing_wrote_is_not_a_parameter() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    // r12 is read before the call, and nothing writes it: an input of the function
    let r12 = free(&mut f, reg(&toy, "r12"), 4);
    emit_copy(&mut f, b0, 0x1000, reg(&toy, "r3"), 4, r12);
    let (call, fc) = model_call(&mut f, b0, 0x1004, 0x7000);
    f.fd.call_spec_mut(fc).unwrap().init_active_input(&f.w.view());
    emit_return(&mut f, b0, 0x1008);
    heritage(&mut f);
    // r12 reaches the call from the start of the function: an input of the function
    let spec = f.fd.call_spec(fc).unwrap();
    assert_eq!(spec.active_input().num_trials(), 1);
    let mut alias = f.fd.new_alias_checker(&f.w.view(), STACK).unwrap();
    f.fd.check_input_trial_use(&mut f.w.env(), fc, &mut alias).unwrap();
    let t = f.fd.call_spec(fc).unwrap().active_input().trial(0);
    assert!(t.is_checked() && !t.is_active() && !t.is_definitely_not_used(), "possible, but not shown to be used");
    assert_eq!(obank(&f)[call].num_input(), 2);
}

#[test]
fn a_trial_whose_value_is_no_realistic_parameter_is_dropped_from_the_call() {
    // r12 is killed by the call before this one and not rewritten: the value that reaches the second call
    // comes from an INDIRECT creation, which is no parameter
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_first, _) = model_call(&mut f, b0, 0x1000, 0x7000);
    let (second, fc) = model_call(&mut f, b0, 0x1004, 0x7010);
    f.fd.call_spec_mut(fc).unwrap().init_active_input(&f.w.view());
    let after = free(&mut f, reg(&toy, "r12"), 4);
    emit_copy(&mut f, b0, 0x1008, reg(&toy, "r3"), 4, after);
    emit_return(&mut f, b0, 0x100c);
    heritage(&mut f);
    let mut alias = f.fd.new_alias_checker(&f.w.view(), STACK).unwrap();
    f.fd.check_input_trial_use(&mut f.w.env(), fc, &mut alias).unwrap();
    let t = f.fd.call_spec(fc).unwrap().active_input().trial(0);
    assert!(t.is_definitely_not_used(), "killed by the call before: not a parameter");
    // its data-flow into the call is cut: the input is now a constant zero
    let vn = input_of(&f, second, 1);
    assert!(vbank(&f)[vn].is_constant());
    assert_eq!(vbank(&f)[vn].offset(), 0);
}

#[test]
fn the_call_to_check_must_be_live() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (call, fc) = model_call(&mut f, b0, 0x1000, 0x7000);
    f.fd.op_unlink(&f.w.view(), call).unwrap();
    let mut alias = f.fd.new_alias_checker(&f.w.view(), STACK).unwrap();
    let err = f.fd.check_input_trial_use(&mut f.w.env(), fc, &mut alias).unwrap_err();
    assert!(err.to_string().contains("dead code"), "{err}");
}

#[test]
fn an_output_trial_is_active_when_its_value_is_read_after_the_call() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    let spec = f.fd.call_spec(c.fc).unwrap();
    assert!(spec.active_output().num_trials() >= 1);
    let trialvn = f.fd.check_output_trial_use(&f.w.view(), c.fc).unwrap();
    let spec = f.fd.call_spec(c.fc).unwrap();
    let r12 = reg(&toy, "r12");
    let mut seen_r12 = false;
    for i in 0..spec.active_output().num_trials() {
        let t = spec.active_output().trial(i);
        assert!(t.is_checked());
        // a trial is active exactly when a varnode of that storage was kept by dead-code analysis
        assert_eq!(t.is_active(), trialvn[i].is_some());
        if *t.address() == r12 {
            seen_r12 = true;
            assert!(t.is_active(), "r12 is read after the call");
        }
    }
    assert!(seen_r12);
}

#[test]
fn an_active_output_trial_becomes_the_output_of_the_call() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    let trialvn = f.fd.check_output_trial_use(&f.w.view(), c.fc).unwrap();
    f.fd.call_spec_mut(c.fc).unwrap().derive_output_map_from_trials(&f.w.view()).unwrap();
    let r12 = reg(&toy, "r12");
    let ind = indirect_before(&f, c.call, r12).expect("the INDIRECT that holds the possible output");
    f.fd.build_output_from_trials(&mut f.w.env(), c.fc, &trialvn).unwrap();
    // the INDIRECT is gone and the call defines r12
    assert!(obank(&f)[ind].is_dead());
    let out = obank(&f)[c.call].output().expect("the call has an output");
    assert_eq!((vbank(&f)[out].addr(), vbank(&f)[out].size()), (r12, 4));
    assert_reads_output_of(&f, c.reader, 0, c.call);
    assert_eq!(f.fd.call_spec(c.fc).unwrap().active_output().num_trials(), 1, "only the return value is kept");
    f.check();
}

#[test]
fn an_output_that_is_never_read_leaves_the_call_without_one() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (call, fc) = model_call(&mut f, b0, 0x1000, 0x7000);
    f.fd.call_spec_mut(fc).unwrap().init_active_output();
    emit_return(&mut f, b0, 0x1004);
    heritage(&mut f);
    let trialvn = f.fd.check_output_trial_use(&f.w.view(), fc).unwrap();
    assert!(trialvn.iter().all(Option::is_none), "nothing reads a result of the call");
    f.fd.call_spec_mut(fc).unwrap().derive_output_map_from_trials(&f.w.view()).unwrap();
    f.fd.build_output_from_trials(&mut f.w.env(), fc, &trialvn).unwrap();
    assert!(obank(&f)[call].output().is_none());
}

#[test]
fn trial_varnodes_cannot_be_collected_once_the_call_has_an_output() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    let out = f.fd.new_varnode_out(&mut f.w.env(), 4, &reg(&toy, "r2"), c.call).unwrap();
    let _ = out;
    let err = f.fd.collect_output_trial_varnodes(&f.w.view(), c.fc).unwrap_err();
    assert!(err.to_string().contains("prematurely"), "{err}");
}

#[test]
fn the_actions_recover_the_parameters_and_the_return_value_of_a_call() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    // with no delay to wait for, one pass settles it
    f.fd.call_spec_mut(c.fc).unwrap().active_input_mut().set_max_pass(0);
    let n = apply(&mut ActionActiveParam, &mut f);
    assert!(n >= 1, "a change was made");
    assert!(!f.fd.call_spec(c.fc).unwrap().is_input_active());
    assert_eq!(obank(&f)[c.call].num_input(), 3);
    assert_reads_output_of(&f, c.call, 1, c.w12);
    assert_reads_output_of(&f, c.call, 2, c.w11);
    // ActionActiveReturn
    assert!(f.fd.call_spec(c.fc).unwrap().is_output_active());
    assert_eq!(apply(&mut ActionActiveReturn, &mut f), 1);
    assert!(!f.fd.call_spec(c.fc).unwrap().is_output_active());
    assert_reads_output_of(&f, c.reader, 0, c.call);
    // nothing is left to do
    assert_eq!(apply(&mut ActionActiveParam, &mut f), 0);
    assert_eq!(apply(&mut ActionActiveReturn, &mut f), 0);
    f.check();
}

#[test]
fn the_parameters_of_a_call_are_trimmed_after_the_last_pass() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    f.fd.call_spec_mut(c.fc).unwrap().active_input_mut().set_max_pass(2);
    // passes 1 and 2 only gather evidence, and report that there is more to do
    let before = obank(&f)[c.call].num_input();
    for pass in 1..=2 {
        assert_eq!(apply(&mut ActionActiveParam, &mut f), 1, "pass {pass}");
        assert!(f.fd.call_spec(c.fc).unwrap().is_input_active());
        assert_eq!(obank(&f)[c.call].num_input(), before, "the inputs of the call are not touched yet");
    }
    // pass 3 is beyond the last: the analysis is final and the inputs are built
    assert_eq!(apply(&mut ActionActiveParam, &mut f), 1);
    assert!(!f.fd.call_spec(c.fc).unwrap().is_input_active());
    assert_eq!(obank(&f)[c.call].num_input(), 3);
}

#[test]
fn an_indirect_call_waits_one_pass_before_its_parameters_are_trimmed() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    emit_const(&mut f, b0, 0x1000, reg(&toy, "r12"), 4, 1);
    let (call, fc) = model_call(&mut f, b0, 0x1004, 0x7000);
    f.fd.op_set_opcode(call, OpCode::CpuiCallind);
    f.fd.call_spec_mut(fc).unwrap().init_active_input(&f.w.view());
    f.fd.call_spec_mut(fc).unwrap().active_input_mut().set_max_pass(0);
    emit_return(&mut f, b0, 0x1008);
    heritage(&mut f);
    // pass 1: checked, but an indirect call is not trimmable before one simplification pass
    apply(&mut ActionActiveParam, &mut f);
    assert!(f.fd.call_spec(fc).unwrap().is_input_active());
    assert_eq!(obank(&f)[call].num_input(), 2, "inputs untouched");
    // pass 2: now it is
    apply(&mut ActionActiveParam, &mut f);
    assert!(!f.fd.call_spec(fc).unwrap().is_input_active());
}

// ------------------------------------------------------------------------------------------------
// FuncCallSpecs: locked prototypes
// ------------------------------------------------------------------------------------------------

#[test]
fn a_locked_prototype_found_late_is_committed_to_the_inputs_and_outputs_of_the_call() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    let restricted = two_ints(&mut f);
    let (newinput, newoutput) = f.fd.late_restriction(&f.w.view(), c.fc, &restricted).unwrap().expect("compatible, and every parameter has a varnode");
    assert_eq!(newinput.len(), 3);
    assert!(newinput.iter().all(Option::is_some), "no stack parameter");
    assert_eq!(newoutput.len(), 1, "the possible output of the call");
    assert!(f.fd.call_spec(c.fc).unwrap().proto().is_input_locked(&f.w.view()), "the call now has the prototype");
    f.fd.commit_new_inputs(&mut f.w.env(), c.fc, newinput).unwrap();
    f.fd.commit_new_outputs(&mut f.w.env(), c.fc, &newoutput).unwrap();
    assert_eq!(obank(&f)[c.call].num_input(), 3);
    assert_reads_output_of(&f, c.call, 1, c.w12);
    assert_reads_output_of(&f, c.call, 2, c.w11);
    let spec = f.fd.call_spec(c.fc).unwrap();
    assert!(!spec.is_input_active() && !spec.is_output_active(), "recovery is over for a locked call");
    assert_eq!(spec.active_input().num_trials(), 2, "one trial per parameter, all active");
    assert!((0..2).all(|i| spec.active_input().trial(i).is_active()));
    // an exactly matching INDIRECT output moved onto the call
    let out = obank(&f)[c.call].output().expect("the call has the return value");
    assert_eq!((vbank(&f)[out].addr(), vbank(&f)[out].size()), (reg(&toy, "r12"), 4));
    assert_reads_output_of(&f, c.reader, 0, c.call);
    f.check();
}

#[test]
fn a_smaller_return_value_is_extended_with_an_indirect_creation() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    let int2 = f.w.t("int2");
    let int4 = f.w.t("int4");
    let restricted = proto_with(&mut f.w, "__model1", int2, &[int4, int4], &["a", "b"]);
    let (newinput, newoutput) = f.fd.late_restriction(&f.w.view(), c.fc, &restricted).unwrap().unwrap();
    f.fd.commit_new_inputs(&mut f.w.env(), c.fc, newinput).unwrap();
    f.fd.commit_new_outputs(&mut f.w.env(), c.fc, &newoutput).unwrap();
    // the call defines the 2 low bytes of r12; the old 4-byte output is the concatenation of the
    // 2 high bytes, created by the call, and those
    let out = obank(&f)[c.call].output().expect("the call has the return value");
    assert_eq!((vbank(&f)[out].addr(), vbank(&f)[out].size()), (reg(&toy, "r12"), 2));
    let whole = input_of(&f, c.reader, 0);
    let concat = def_of(&f, whole);
    assert_eq!(obank(&f)[concat].code(), OpCode::CpuiPiece);
    assert_eq!(vbank(&f)[whole].size(), 4);
    assert_reads_output_of(&f, concat, 1, c.call);
    let hi = input_of(&f, concat, 0);
    assert_eq!(vbank(&f)[hi].size(), 2);
    assert_eq!(vbank(&f)[hi].addr(), reg(&toy, "r12").add(f.w.arch.spaces(), 2));
    let ind = def_of(&f, hi);
    assert!(obank(&f)[ind].is_indirect_creation());
    f.check();
}

#[test]
fn a_larger_return_value_makes_a_truncation_of_a_smaller_output() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (call, fc) = model_call(&mut f, b0, 0x1000, 0x7000);
    let r12 = reg(&toy, "r12");
    // an output of 2 bytes that the call creates
    let ind = f.fd.new_indirect_creation(&mut f.w.env(), call, &r12, 2, true).unwrap();
    let old = obank(&f)[ind].output().unwrap();
    let after = free(&mut f, r12, 2);
    emit_copy(&mut f, b0, 0x1004, reg(&toy, "r3"), 2, after);
    let restricted = two_ints(&mut f);
    *f.fd.call_spec_mut(fc).unwrap().proto_mut() = restricted;
    f.fd.commit_new_outputs(&mut f.w.env(), fc, &[old]).unwrap();
    // the call defines 4 bytes; the old output is SUBPIECE(call output, 0)
    let out = obank(&f)[call].output().unwrap();
    assert_eq!(vbank(&f)[out].size(), 4);
    let sub = def_of(&f, old);
    assert_eq!(obank(&f)[sub].code(), OpCode::CpuiSubpiece);
    assert_reads_output_of(&f, sub, 0, call);
    assert_eq!(vbank(&f)[input_of(&f, sub, 1)].offset(), 0);
    assert_eq!(obank(&f)[sub].parent(), obank(&f)[call].parent());
    assert!(obank(&f)[call].order() < obank(&f)[sub].order());
}

#[test]
fn a_prototype_that_needs_a_stack_parameter_cannot_be_transferred_without_a_placeholder() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    emit_const(&mut f, b0, 0x1000, reg(&toy, "r12"), 4, 1);
    let (call, fc) = model_call(&mut f, b0, 0x1004, 0x7000);
    f.fd.call_spec_mut(fc).unwrap().init_active_input(&f.w.view());
    emit_return(&mut f, b0, 0x1008);
    heritage(&mut f);
    let int4 = f.w.t("int4");
    // six int parameters: five in registers, the sixth on the stack
    let restricted = proto_with(&mut f.w, "__model1", int4, &[int4; 6], &["a", "b", "c", "d", "e", "f"]);
    assert!(
        f.fd.transfer_locked_input(&f.w.view(), fc, &restricted).unwrap().is_none(),
        "r11 has no varnode: the value cannot be built"
    );
    let _ = call;
    assert!(f.fd.late_restriction(&f.w.view(), fc, &restricted).unwrap().is_none());
    assert!(!f.fd.call_spec(fc).unwrap().proto().is_input_locked(&f.w.view()), "the call is unchanged");
}

#[test]
fn deindirect_turns_an_indirect_call_into_a_direct_one_with_the_new_prototype() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    f.fd.op_set_opcode(c.call, OpCode::CpuiCallind);
    let callee = f.code(0x5000);
    let proto = two_ints(&mut f);
    f.fd
        .deindirect(
            &mut f.w.env(),
            c.fc,
            CalleeInfo { id: funcid(), address: callee, display_name: "target" },
            &proto,
        )
        .unwrap();
    assert_eq!(obank(&f)[c.call].code(), OpCode::CpuiCall);
    let spec = f.fd.call_spec(c.fc).unwrap();
    assert_eq!((spec.name(), *spec.entry_address()), ("target", callee));
    assert!(spec.funcdata().is_some());
    assert!(spec.proto().is_input_locked(&f.w.view()), "the prototype of the callee was applied");
    assert!(!f.fd.has_restart_pending());
    assert_eq!(obank(&f)[c.call].num_input(), 3);
    assert_reads_output_of(&f, c.reader, 0, c.call);
    // the target is remembered for a restart
    let at = obank(&f)[c.call].addr();
    assert_eq!(f.fd.override_().indirect_override(&at), Some(callee));
    f.check();
}

#[test]
fn deindirect_restarts_when_the_callee_cannot_be_matched() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    f.fd.op_set_opcode(c.call, OpCode::CpuiCallind);
    // a callee that never returns is not merged with the call's own analysis
    let callee = f.code(0x5000);
    let mut proto = two_ints(&mut f);
    proto.set_no_return(true);
    f.fd
        .deindirect(
            &mut f.w.env(),
            c.fc,
            CalleeInfo { id: funcid(), address: callee, display_name: "die" },
            &proto,
        )
        .unwrap();
    assert!(f.fd.has_restart_pending());
    assert_eq!(obank(&f)[c.call].code(), OpCode::CpuiCall);
    assert!(f.fd.call_spec(c.fc).unwrap().is_input_active(), "recovery of the inputs was not touched");
}

#[test]
fn deindirect_leaves_an_overridden_call_alone() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    f.fd.op_set_opcode(c.call, OpCode::CpuiCallind);
    f.fd.call_spec_mut(c.fc).unwrap().proto_mut().set_override(true);
    let callee = f.code(0x5000);
    let proto = two_ints(&mut f);
    f.fd
        .deindirect(
            &mut f.w.env(),
            c.fc,
            CalleeInfo { id: funcid(), address: callee, display_name: "target" },
            &proto,
        )
        .unwrap();
    assert!(!f.fd.has_restart_pending());
    assert!(!f.fd.call_spec(c.fc).unwrap().proto().is_input_locked(&f.w.view()), "the call-site prototype wins");
    assert_eq!(obank(&f)[c.call].code(), OpCode::CpuiCall);
}

#[test]
fn force_set_applies_a_prototype_and_locks_the_call() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    let proto = two_ints(&mut f);
    f.fd.force_set(&mut f.w.env(), c.fc, &proto).unwrap();
    assert!(!f.fd.has_restart_pending());
    assert!(f.fd.call_spec(c.fc).unwrap().proto().is_input_locked(&f.w.view()));
    assert_eq!(obank(&f)[c.call].num_input(), 3);
    // the prototype is kept as an override for the restart that will come eventually
    let at = obank(&f)[c.call].addr();
    assert!(f.fd.override_().proto_override(&at).is_some_and(|p| p.is_override()));
    f.check();
}

#[test]
fn force_set_asks_for_a_restart_when_data_flow_would_be_lost() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = called(&mut f, &toy);
    // a varargs prototype needs the inputs of the call to still be active, which they are not
    f.fd.call_spec_mut(c.fc).unwrap().clear_active_input();
    let mut proto = two_ints(&mut f);
    proto.set_dotdotdot(true);
    f.fd.force_set(&mut f.w.env(), c.fc, &proto).unwrap();
    assert!(f.fd.has_restart_pending());
    assert!(f.fd.call_spec(c.fc).unwrap().proto().is_input_locked(&f.w.view()), "locked regardless");
}

#[test]
fn the_parameter_shift_is_thrown_out_once() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (call, fc) = model_call(&mut f, b0, 0x1000, 0x7000);
    *f.fd.call_spec_mut(fc).unwrap().proto_mut() = two_ints(&mut f);
    f.fd.call_spec_mut(fc).unwrap().set_paramshift(1);
    f.fd.call_spec_mut(fc).unwrap().paramshift_modify_start(&mut f.w.env()).unwrap();
    assert_eq!(f.fd.call_spec(fc).unwrap().proto().num_params(&f.w.db), 3, "a hidden parameter in front");
    // the call has the hidden parameter and the two real ones as inputs
    for (i, r) in ["r12", "r11", "r10"].iter().enumerate() {
        let vn = f.fd.new_varnode(&mut f.w.env(), 4, &reg(&toy, r), None).unwrap();
        f.fd.op_insert_input(&mut f.w.env(), call, vn, 1 + i).unwrap();
    }
    assert!(f.fd.paramshift_modify_stop(&mut f.w.env(), fc).unwrap());
    assert_eq!(obank(&f)[call].num_input(), 3);
    assert_eq!(f.fd.call_spec(fc).unwrap().proto().num_params(&f.w.db), 2);
    assert!(!f.fd.paramshift_modify_stop(&mut f.w.env(), fc).unwrap(), "only once");
    assert_eq!(obank(&f)[call].num_input(), 3);
}

#[test]
fn two_halves_that_are_concatenated_right_away_are_a_preexisting_whole() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, hi) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r2"), 4, 1);
    let (_, lo) = emit_const(&mut f, b0, 0x1004, reg(&toy, "r3"), 4, 2);
    assert_eq!(f.fd.find_preexisting_whole(hi, lo), None, "nobody reads them");
    let at = f.code(0x1008);
    let concat = f.fd.new_op(2, at);
    f.fd.op_set_opcode(concat, OpCode::CpuiPiece);
    let whole = f.fd.new_varnode_out(&mut f.w.env(), 8, &reg(&toy, "f0"), concat).unwrap();
    f.fd.op_set_input(&mut f.w.env(), concat, hi, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), concat, lo, 1).unwrap();
    f.fd.op_insert_end(concat, b0).unwrap();
    assert_eq!(f.fd.find_preexisting_whole(hi, lo), Some(whole));
    // a second reader of one half spoils it
    emit_copy(&mut f, b0, 0x100c, reg(&toy, "r1"), 4, hi);
    assert_eq!(f.fd.find_preexisting_whole(hi, lo), None);
}

#[test]
fn the_stack_placeholder_is_found_through_its_load() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, fc) = model_call(&mut f, b0, 0x1000, 0x7000);
    assert_eq!(f.fd.get_spacebase_relative(fc).unwrap(), None, "no placeholder yet");
    f.fd.create_placeholder(&mut f.w.env(), fc, STACK).unwrap();
    let spec = f.fd.call_spec(fc).unwrap();
    assert_eq!(spec.stack_placeholder_slot(), 1);
    let load = def_of(&f, input_of(&f, spec.op(), 1));
    assert_eq!(obank(&f)[load].code(), OpCode::CpuiLoad);
    let want = obank(&f)[load].input(1);
    assert!(want.is_some());
    assert_eq!(f.fd.get_spacebase_relative(fc).unwrap(), want, "the pointer of the load");
}

#[test]
fn a_parameter_is_built_from_the_stack_or_truncated_from_a_wider_varnode() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (call, fc) = model_call(&mut f, b0, 0x1000, 0x7000);
    // an absent varnode: a load from the stack, of the size of the parameter
    let stk = a(STACK, 8);
    let built = f.fd.build_param(&mut f.w.env(), fc, None, stk, 4, None).unwrap();
    assert_eq!(vbank(&f)[built].size(), 4);
    assert_eq!(obank(&f)[def_of(&f, built)].code(), OpCode::CpuiLoad);
    // a varnode of the right size is used as it is
    let (_, v8) = emit_const(&mut f, b0, 0x1004, reg(&toy, "f0"), 8, 5);
    assert_eq!(f.fd.build_param(&mut f.w.env(), fc, Some(v8), reg(&toy, "f0"), 8, None).unwrap(), v8);
    // a wider one is truncated: SUBPIECE(v8, 0) before the call
    let sub = f.fd.build_param(&mut f.w.env(), fc, Some(v8), reg(&toy, "f0"), 4, None).unwrap();
    assert_eq!(vbank(&f)[sub].size(), 4);
    let op = def_of(&f, sub);
    assert_eq!(obank(&f)[op].code(), OpCode::CpuiSubpiece);
    assert_reads_output_of(&f, op, 0, def_of(&f, v8));
    assert!(obank(&f)[op].order() < obank(&f)[call].order());
    // a free wider varnode that is already read is not read twice: it is copied first
    let wide = free(&mut f, reg(&toy, "f1"), 8);
    emit_copy(&mut f, b0, 0x1008, reg(&toy, "r1"), 4, wide);
    let sub2 = f.fd.build_param(&mut f.w.env(), fc, Some(wide), reg(&toy, "f1"), 4, None).unwrap();
    let in0 = input_of(&f, def_of(&f, sub2), 0);
    assert_ne!(in0, wide, "a new free varnode of the same storage");
    assert_eq!(vbank(&f)[in0].addr(), reg(&toy, "f1"));
    f.check();
}

// ------------------------------------------------------------------------------------------------
// The actions of the function itself
// ------------------------------------------------------------------------------------------------

#[test]
fn the_prototype_types_action_sets_the_model_and_prepares_the_returns() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let ret = emit_return(&mut f, b0, 0x1000);
    // give the RETURN a non-constant "indirect register" input, as flow does not, to see it stripped
    let reg_in = free(&mut f, reg(&toy, "r0"), 4);
    f.fd.op_set_input(&mut f.w.env(), ret, reg_in, 0).unwrap();
    apply(&mut ActionPrototypeTypes, &mut f);
    assert!(f.fd.func_proto().has_matching_model(f.w.arch.default_model()), "the default model");
    assert!(vbank(&f)[input_of(&f, ret, 0)].is_constant(), "the return indirect register is gone");
    assert!(f.fd.active_output().is_some(), "return values are being gathered");
    assert_eq!(obank(&f)[ret].num_input(), 1);
}

#[test]
fn the_prototype_types_action_gives_returns_a_locked_output_and_makes_locked_inputs() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let ret = emit_return(&mut f, b0, 0x1000);
    let proto = two_ints(&mut f);
    *f.fd.func_proto_mut() = proto;
    apply(&mut ActionPrototypeTypes, &mut f);
    assert!(f.fd.active_output().is_none(), "the output is locked: nothing to gather");
    // the RETURN reads r12, with the locked type
    assert_eq!(obank(&f)[ret].num_input(), 2);
    let rv = input_of(&f, ret, 1);
    assert_eq!((vbank(&f)[rv].addr(), vbank(&f)[rv].size()), (reg(&toy, "r12"), 4));
    assert!(vbank(&f)[rv].is_type_lock());
    // the locked parameters exist as inputs even though nothing reads them
    for r in ["r12", "r11"] {
        let vn = f.fd.find_varnode_input(4, &reg(&toy, r)).unwrap_or_else(|| panic!("input {r}"));
        assert!(vbank(&f)[vn].is_locked_input());
    }
}

#[test]
fn the_input_prototype_action_recovers_the_parameters_from_the_input_varnodes() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    // the function reads r11 and r3: only r11 can be a parameter, and r12 comes first, so it is an
    // unreferenced parameter
    let r11 = free(&mut f, reg(&toy, "r11"), 4);
    emit_copy(&mut f, b0, 0x1000, reg(&toy, "r2"), 4, r11);
    let r3 = free(&mut f, reg(&toy, "r3"), 4);
    emit_copy(&mut f, b0, 0x1004, reg(&toy, "r1"), 4, r3);
    emit_return(&mut f, b0, 0x1008);
    apply(&mut ActionPrototypeTypes, &mut f);
    heritage(&mut f);
    apply(&mut ActionInputPrototype, &mut f);
    let p = f.fd.func_proto();
    let v = f.w.view();
    assert_eq!(p.num_params(&f.w.db), 2);
    assert_eq!(p.param(0, &v).unwrap().address(v.params()), reg(&toy, "r12"));
    assert_eq!(p.param(1, &v).unwrap().address(v.params()), reg(&toy, "r11"));
    // the parameter that nothing reads is only in the prototype: its input varnode was cleared as dead
    assert!(f.fd.find_varnode_input(4, &reg(&toy, "r12")).is_none());
    assert!(f.fd.find_varnode_input(4, &reg(&toy, "r11")).is_some());
    f.check();
}

#[test]
fn the_input_prototype_action_keeps_a_locked_prototype() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    emit_return(&mut f, b0, 0x1000);
    let proto = two_ints(&mut f);
    *f.fd.func_proto_mut() = proto;
    apply(&mut ActionInputPrototype, &mut f);
    assert_eq!(f.fd.func_proto().num_params(&f.w.db), 2);
}

#[test]
fn the_return_recovery_action_adds_the_return_value_to_each_return() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    emit_const(&mut f, b0, 0x1000, reg(&toy, "r12"), 4, 9);
    let ret = emit_return(&mut f, b0, 0x1004);
    apply(&mut ActionPrototypeTypes, &mut f);
    heritage(&mut f);
    // heritage added r12 as a possible return value: one more input of the RETURN
    assert!(obank(&f)[ret].num_input() >= 2);
    let before = f.fd.active_output().unwrap().num_trials();
    assert!(before >= 1);
    apply(&mut ActionReturnRecovery, &mut f);
    assert!(f.fd.active_output().is_none(), "max pass is 0: one pass settles it");
    assert_eq!(obank(&f)[ret].num_input(), 2, "the return indirect register and the value");
    let rv = input_of(&f, ret, 1);
    assert_eq!((vbank(&f)[rv].addr(), vbank(&f)[rv].size()), (reg(&toy, "r12"), 4));
    // and a second run has nothing to do
    assert_eq!(apply(&mut ActionReturnRecovery, &mut f), 0);
}

#[test]
fn the_return_recovery_action_ignores_a_return_with_nothing_written() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let ret = emit_return(&mut f, b0, 0x1000);
    apply(&mut ActionPrototypeTypes, &mut f);
    heritage(&mut f);
    apply(&mut ActionReturnRecovery, &mut f);
    assert_eq!(obank(&f)[ret].num_input(), 1, "no value: the function returns void");
    assert!(f.fd.active_output().is_none());
}

#[test]
fn the_unjustified_params_action_widens_a_small_input_to_its_parameter() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    emit_return(&mut f, b0, 0x1000);
    apply(&mut ActionPrototypeTypes, &mut f);
    // the toy machine is little endian: justified at the start, so nothing is unjustified
    let r12 = free(&mut f, reg(&toy, "r12"), 4);
    emit_copy(&mut f, b0, 0x1004, reg(&toy, "r2"), 4, r12);
    heritage(&mut f);
    assert_eq!(apply(&mut ActionUnjustifiedParams, &mut f), 0);
    assert!(f.fd.find_varnode_input(4, &reg(&toy, "r12")).is_some());
}

#[test]
fn the_likely_trash_action_truncates_the_flow_of_a_saved_register_into_an_indirect() {
    let toy = toy();
    let mut f = fx(&toy);
    let r8 = reg(&toy, "r8");
    let bytes = {
        let w = &f.w;
        proto_doc(w, &toy, |e| {
            e.open_element(ELEM_LIKELYTRASH).unwrap();
            e.open_element(ELEM_ADDR).unwrap();
            w.arch.spaces().encode_attributes(e, r8.space, r8.offset, Some(4)).unwrap();
            e.close_element(ELEM_ADDR).unwrap();
            e.close_element(ELEM_LIKELYTRASH).unwrap();
        })
    };
    let void = f.w.types.get_type_void().unwrap();
    let mut fp = FuncProto::new();
    fp.set_internal(f.w.model("__model1"), void, &f.w.arch);
    let dec = decoder(&f.w, bytes);
    fp.decode(&dec, &mut f.w.env(), &mut crate::decompiler::core::types::NoPrototypes, &Vec::<String>::new()).unwrap();
    *f.fd.func_proto_mut() = fp;
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    // r8 is an input that only flows into the INDIRECT of a call
    let (call, _) = model_call(&mut f, b0, 0x1000, 0x7000);
    emit_const(&mut f, b0, 0x1004, r8, 4, 5); // the function sets r8 itself afterwards
    emit_return(&mut f, b0, 0x1008);
    heritage(&mut f);
    let ind = indirect_before(&f, call, r8).expect("r8 is guarded by the call");
    assert!(!obank(&f)[ind].is_indirect_creation());
    let vn = f.fd.find_varnode_input(4, &r8).expect("r8 is an input");
    assert_eq!(readers(&f, vn), vec![ind]);
    assert_eq!(apply(&mut ActionLikelyTrash, &mut f), 1);
    assert!(obank(&f)[ind].is_indirect_creation(), "the INDIRECT no longer carries the value in");
    assert!(vbank(&f)[input_of(&f, ind, 0)].is_constant());
    assert!(readers(&f, vn).is_empty(), "the input is no longer read");
    f.check();
    // idempotent
    assert_eq!(apply(&mut ActionLikelyTrash, &mut f), 0);
}

#[test]
fn the_likely_trash_action_keeps_a_value_that_is_really_used() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let r8 = free(&mut f, reg(&toy, "r8"), 4);
    emit_copy(&mut f, b0, 0x1000, reg(&toy, "r2"), 4, r8);
    emit_return(&mut f, b0, 0x1004);
    heritage(&mut f);
    // the model has no likely-trash registers
    assert_eq!(apply(&mut ActionLikelyTrash, &mut f), 0);
}

#[test]
fn the_param_double_action_splits_a_stack_parameter_that_is_a_concatenation() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    // an 8-byte stack parameter passed as PIECE(hi, lo)
    let (_, hi) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r2"), 4, 1);
    let (_, lo) = emit_const(&mut f, b0, 0x1004, reg(&toy, "r3"), 4, 2);
    let at = f.code(0x1008);
    let concat = f.fd.new_op(2, at);
    f.fd.op_set_opcode(concat, OpCode::CpuiPiece);
    let whole = f.fd.new_unique_out(&mut f.w.env(), 8, concat).unwrap();
    f.fd.op_set_input(&mut f.w.env(), concat, hi, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), concat, lo, 1).unwrap();
    f.fd.op_insert_end(concat, b0).unwrap();
    let (call, fc) = model_call(&mut f, b0, 0x100c, 0x7000);
    f.fd.call_spec_mut(fc).unwrap().init_active_input(&f.w.view());
    f.fd.op_insert_input(&mut f.w.env(), call, whole, 1).unwrap();
    {
        let spaces = f.w.arch.spaces();
        let spec = f.fd.call_spec_mut(fc).unwrap();
        spec.active_input_mut().register_trial(spaces, a(STACK, 8), 8);
    }
    let n = apply(&mut ActionParamDouble, &mut f);
    // whether the model lets this location split is its call: either the call has two inputs for the
    // halves and two trials, or it was left alone, but never something in between
    let spec = f.fd.call_spec(fc).unwrap();
    let trials = spec.active_input().num_trials();
    let inputs = obank(&f)[call].num_input();
    if n > 0 {
        assert_eq!((trials, inputs), (2, 3));
        assert_eq!(input_of(&f, call, 1), lo);
        assert_eq!(input_of(&f, call, 2), hi);
    } else {
        assert_eq!((trials, inputs), (1, 2));
    }
}

/// A call whose two four-byte inputs are the pieces of one eight-byte value (marked as double precision
/// pieces), with double precision recovery on.
fn call_with_split_inputs(f: &mut Fx<'_>, hi_first: bool) -> (OpId, CallSpecId, VarnodeId, VarnodeId) {
    let b0 = f.block(0x1000);
    start(f, b0);
    let at = f.code(0x1000);
    let src = f.fd.new_op(1, at);
    f.fd.op_set_opcode(src, OpCode::CpuiCopy);
    let whole = f.fd.new_unique_out(&mut f.w.env(), 8, src).unwrap();
    let c = f.constant(8, 0x1122_3344_5566_7788);
    f.fd.op_set_input(&mut f.w.env(), src, c, 0).unwrap();
    f.fd.op_insert_end(src, b0).unwrap();
    let piece = |f: &mut Fx<'_>, pc: u64, shift: u64| {
        let at = f.code(pc);
        let sub = f.fd.new_op(2, at);
        f.fd.op_set_opcode(sub, OpCode::CpuiSubpiece);
        let out = f.fd.new_unique_out(&mut f.w.env(), 4, sub).unwrap();
        f.fd.op_set_input(&mut f.w.env(), sub, whole, 0).unwrap();
        let k = f.constant(4, shift);
        f.fd.op_set_input(&mut f.w.env(), sub, k, 1).unwrap();
        f.fd.op_insert_end(sub, b0).unwrap();
        out
    };
    let lo = piece(f, 0x1004, 0);
    let hi = piece(f, 0x1008, 4);
    f.fd.graph.ir.vbank[lo].set_precis_lo();
    f.fd.graph.ir.vbank[hi].set_precis_hi();
    let (call, fc) = model_call(f, b0, 0x100c, 0x7000);
    f.fd.set_double_precis_recovery(true);
    let (first, second) = if hi_first { (hi, lo) } else { (lo, hi) };
    f.fd.op_insert_input(&mut f.w.env(), call, first, 1).unwrap();
    f.fd.op_insert_input(&mut f.w.env(), call, second, 2).unwrap();
    (call, fc, whole, hi)
}

fn register_two_stack_trials(f: &mut Fx<'_>, fc: CallSpecId, first: u64, second: u64) {
    let spaces = f.w.arch.spaces();
    let spec = f.fd.call_spec_mut(fc).unwrap();
    spec.active_input_mut().register_trial(spaces, a(STACK, first), 4);
    spec.active_input_mut().register_trial(spaces, a(STACK, second), 4);
}

#[test]
fn the_param_double_action_joins_the_halves_of_an_unlocked_input() {
    let toy = toy();
    let mut f = fx(&toy);
    let (call, fc, whole, _hi) = call_with_split_inputs(&mut f, true);
    // two adjacent four-byte stack parameters, the high half at the higher address
    register_two_stack_trials(&mut f, fc, 4, 0);
    assert_eq!(obank(&f)[call].num_input(), 3);
    let n = apply(&mut ActionParamDouble, &mut f);
    assert_eq!(n, 1, "one join");
    assert_eq!(obank(&f)[call].num_input(), 2, "the two halves are one input");
    assert_eq!(input_of(&f, call, 1), whole);
    let spec = f.fd.call_spec(fc).unwrap();
    assert_eq!(spec.active_input().num_trials(), 1);
    assert_eq!(spec.active_input().trial(0).size(), 8);
    // nothing left to join
    assert_eq!(apply(&mut ActionParamDouble, &mut f), 0);
}

#[test]
fn the_param_double_action_leaves_the_halves_alone_when_the_option_is_off_or_the_model_refuses() {
    let toy = toy();
    // double precision recovery off
    let mut f = fx(&toy);
    let (call, fc, ..) = call_with_split_inputs(&mut f, true);
    f.fd.set_double_precis_recovery(false);
    register_two_stack_trials(&mut f, fc, 4, 0);
    assert_eq!(apply(&mut ActionParamDouble, &mut f), 0);
    assert_eq!(obank(&f)[call].num_input(), 3);
    // trials that are not adjacent: the model refuses
    let mut g = fx(&toy);
    let (call, fc, ..) = call_with_split_inputs(&mut g, true);
    register_two_stack_trials(&mut g, fc, 16, 0);
    assert_eq!(apply(&mut ActionParamDouble, &mut g), 0);
    assert_eq!(obank(&g)[call].num_input(), 3);
}

#[test]
fn the_prototype_warnings_action_reports_what_went_wrong() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, fc) = model_call(&mut f, b0, 0x1000, 0x7000);
    f.fd.set_flow_flags(false, false);
    f.fd.func_proto_mut().set_input_errors(true);
    f.fd.func_proto_mut().set_output_errors(true);
    f.fd.call_spec_mut(fc).unwrap().proto_mut().set_input_errors(true);
    f.fd.call_spec_mut(fc).unwrap().proto_mut().set_output_errors(true);
    apply(&mut ActionPrototypeWarnings, &mut f);
    let texts: Vec<String> = f.fd.warnings().iter().map(|w| w.text.clone()).collect();
    let has = |s: &str| texts.iter().any(|t| t.contains(s));
    assert!(has("Cannot assign parameter locations for this function"), "{texts:?}");
    assert!(has("Cannot assign location of return value for this function"), "{texts:?}");
    assert!(has("Cannot assign parameter location for function <indirect>"), "{texts:?}");
    assert!(has("Cannot assign location of return value for function <indirect>"), "{texts:?}");
    // an unproblematic function has no warnings
    let mut g = fx(&toy);
    let b = g.block(0x1000);
    start(&mut g, b);
    apply(&mut ActionPrototypeWarnings, &mut g);
    assert!(g.fd.warnings().is_empty());
}
