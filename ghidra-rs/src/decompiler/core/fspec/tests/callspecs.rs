//! `FuncCallSpecs`, and the printing and encoding of `fspec` space addresses.

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::database::FuncId;
use crate::decompiler::core::fspec::*;
use crate::decompiler::core::ir::OpId;
use crate::decompiler::core::space::SpaceType;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::PackedEncode;

use super::funcproto::{decoder, proto_with, reg, stack, toy, World};
use super::toy::{a, STACK};

fn ops(n: usize) -> Vec<OpId> {
    let mut m: SlotMap<OpId, ()> = SlotMap::with_key();
    (0..n).map(|_| m.insert(())).collect()
}

fn funcs(n: usize) -> Vec<FuncId> {
    let mut m: SlotMap<FuncId, ()> = SlotMap::with_key();
    (0..n).map(|_| m.insert(())).collect()
}

fn ram(w: &World<'_>, off: u64) -> Address {
    a(w.arch.default_data_space(), off)
}

#[test]
fn a_new_call_has_nothing_known() {
    let toy = toy();
    let w = World::new(&toy);
    let op = ops(1)[0];
    let fc = FuncCallSpecs::new(op, ram(&w, 0x1000));
    assert_eq!(fc.op(), op);
    assert_eq!(*fc.entry_address(), ram(&w, 0x1000));
    assert_eq!(fc.name(), "");
    assert!(fc.funcdata().is_none());
    assert_eq!(fc.effective_extra_pop(), EXTRAPOP_UNKNOWN);
    assert_eq!(fc.spacebase_offset(), OFFSET_UNKNOWN);
    assert_eq!(fc.stack_placeholder_slot(), -1);
    assert_eq!(fc.paramshift(), 0);
    assert_eq!(fc.match_call_count(), 0);
    assert!(!fc.is_input_active() && !fc.is_output_active() && !fc.is_bad_jump_table() && !fc.is_stack_output_lock());
    assert!(fc.active_input().is_recover_subcall() && fc.active_output().is_recover_subcall());
    assert!(!fc.proto().has_model());
}

#[test]
fn the_callee_names_the_call() {
    let toy = toy();
    let w = World::new(&toy);
    let (op, fid) = (ops(2), funcs(2));
    let mut fc = FuncCallSpecs::new(op[0], Address::invalid());
    assert!(fc.entry_address().is_invalid(), "an indirect call has no entry address");
    fc.set_funcdata(Some(CalleeInfo { id: fid[0], address: ram(&w, 0x2000), display_name: "callee" })).unwrap();
    assert_eq!((fc.funcdata(), fc.name()), (Some(fid[0]), "callee"));
    assert_eq!(*fc.entry_address(), ram(&w, 0x2000));
    let err = fc.set_funcdata(Some(CalleeInfo { id: fid[1], address: ram(&w, 0x3000), display_name: "other" })).unwrap_err();
    assert!(err.to_string().contains("multiple times"));
    // an unnamed callee leaves the name alone
    let mut nameless = FuncCallSpecs::new(op[1], Address::invalid());
    nameless.set_funcdata(Some(CalleeInfo { id: fid[1], address: ram(&w, 0x3000), display_name: "" })).unwrap();
    assert_eq!(nameless.name(), "");
    // setAddress overrides the entry
    nameless.set_address(ram(&w, 0x4000));
    assert_eq!(*nameless.entry_address(), ram(&w, 0x4000));
    // no callee: nothing happens, and it can still be set later
    let mut none = FuncCallSpecs::new(op[1], ram(&w, 0x10));
    none.set_funcdata(None).unwrap();
    assert!(none.funcdata().is_none() && *none.entry_address() == ram(&w, 0x10));
}

#[test]
fn a_clone_keeps_the_analysis_settings_but_not_the_trials() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (op, fid) = (ops(2), funcs(1));
    let int4 = w.t("int4");
    let mut fc = FuncCallSpecs::new(op[0], ram(&w, 0x1000));
    *fc.proto_mut() = proto_with(&mut w, "__model1", int4, &[int4], &["a"]);
    fc.set_funcdata(Some(CalleeInfo { id: fid[0], address: ram(&w, 0x2000), display_name: "callee" })).unwrap();
    fc.set_effective_extra_pop(8);
    fc.set_spacebase_offset(0x20);
    fc.set_paramshift(2);
    fc.set_bad_jump_table(true);
    fc.init_active_input(&w.view());
    fc.active_input_mut().register_trial(w.arch.spaces(), reg(&toy, "r12"), 4);
    fc.set_input_bytes_consumed(0, 2);

    let callee = CalleeInfo { id: fid[0], address: ram(&w, 0x2000), display_name: "callee" };
    let dup = fc.clone_for_op(op[1], ram(&w, 0x1000), Some(callee)).unwrap();
    assert_eq!(dup.op(), op[1]);
    assert_eq!((dup.funcdata(), dup.name(), *dup.entry_address()), (Some(fid[0]), "callee", ram(&w, 0x2000)));
    assert_eq!((dup.effective_extra_pop(), dup.spacebase_offset(), dup.paramshift()), (8, 0x20, 2));
    assert!(dup.is_bad_jump_table());
    assert!(!dup.is_input_active(), "the active input is not cloned");
    assert_eq!(dup.active_input().num_trials(), 0);
    assert_eq!(dup.input_bytes_consumed(0), 0);
    assert_eq!(dup.proto().num_params(&w.db), 1);
    assert!(dup.proto().is_input_locked(&w.view()));

    // a callee-less clone takes the entry address of its own op and has no name
    let mut plain = FuncCallSpecs::new(op[0], ram(&w, 0x1000));
    plain.set_effective_extra_pop(4);
    let dup = plain.clone_for_op(op[1], ram(&w, 0x5000), None).unwrap();
    assert_eq!((*dup.entry_address(), dup.name()), (ram(&w, 0x5000), ""));
    assert_eq!(dup.effective_extra_pop(), 4);
}

#[test]
fn bytes_consumed_per_input_only_shrink() {
    let op = ops(1)[0];
    let mut fc = FuncCallSpecs::new(op, Address::invalid());
    assert_eq!(fc.input_bytes_consumed(3), 0);
    assert!(fc.set_input_bytes_consumed(2, 4));
    assert_eq!((fc.input_bytes_consumed(0), fc.input_bytes_consumed(2)), (0, 4));
    assert!(!fc.set_input_bytes_consumed(2, 8));
    assert!(fc.set_input_bytes_consumed(2, 1));
    assert_eq!(fc.input_bytes_consumed(2), 1);
    // zero ("all bytes") can be replaced by any value; as in C++, any smaller value, zero too,
    // then replaces it
    assert!(fc.set_input_bytes_consumed(0, 4));
    assert!(fc.set_input_bytes_consumed(0, 0));
    assert_eq!(fc.input_bytes_consumed(0), 0);
}

#[test]
fn the_stack_placeholder_slot_follows_the_active_input() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (op, int4) = (ops(1)[0], w.t("int4"));
    let mut fc = FuncCallSpecs::new(op, Address::invalid());
    *fc.proto_mut() = proto_with(&mut w, "__model1", int4, &[], &[]);
    fc.set_stack_placeholder_slot(2);
    assert_eq!(fc.stack_placeholder_slot(), 2);
    // the input analysis is not active, so the trials know nothing of it
    fc.init_active_input(&w.view());
    assert!(fc.is_input_active());
    // the model has a stack entry, so some input has a heritage delay: the passes are capped at 3
    assert_eq!(fc.active_input().max_pass(), 3);
    fc.set_stack_placeholder_slot(1);
    // input slot 1 is the placeholder, so the trial slots after it skip it
    fc.active_input_mut().register_trial(w.arch.spaces(), reg(&toy, "r12"), 4);
    fc.active_input_mut().register_trial(w.arch.spaces(), reg(&toy, "r11"), 4);
    assert_eq!(*fc.active_input().trial_for_input_varnode(1 + 1 + 1).address(), reg(&toy, "r11"));
    fc.clear_stack_placeholder_slot();
    assert_eq!(fc.stack_placeholder_slot(), -1);
    fc.clear_active_input();
    assert!(!fc.is_input_active());
    fc.init_active_output();
    assert!(fc.is_output_active());
    fc.clear_active_output();
    assert!(!fc.is_output_active());
    fc.set_stack_output_lock(true);
    assert!(fc.is_stack_output_lock());
}

#[test]
fn joining_adjacent_input_trials() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (op, void, int4) = (ops(1)[0], w.types.get_type_void().unwrap(), w.t("int4"));
    let mut fc = FuncCallSpecs::new(op, Address::invalid());
    {
        let id = w.model("__model1");
        let v = w.types.get_type_void().unwrap();
        let mut p = FuncProto::new();
        p.set_internal(id, v, &w.arch);
        *fc.proto_mut() = p;
    }
    let (hi, lo) = (reg(&toy, "r9"), reg(&toy, "r8"));
    fc.active_input_mut().register_trial(w.arch.spaces(), hi, 4);
    fc.active_input_mut().register_trial(w.arch.spaces(), lo, 4);
    // an active input analysis never joins
    fc.init_active_input(&w.view());
    assert!(!fc.check_input_join(1, true, 4, 4, &w.view()));
    fc.clear_active_input();
    // sizes must match the trials; there must be a following trial
    assert!(!fc.check_input_join(1, true, 8, 4, &w.view()));
    assert!(!fc.check_input_join(1, true, 4, 8, &w.view()));
    assert!(!fc.check_input_join(2, true, 4, 4, &w.view()), "slot 2 has no following trial");
    assert!(!fc.check_input_join(0, true, 4, 4, &w.view()), "slot 0 is the call target, not a parameter");
    // the model decides whether the two registers hold one value; a join of unrelated registers
    // is refused by the model, and the answer matches the model's
    let spaces = w.arch.spaces();
    let model_says = w.arch.model(w.model("__model1")).check_input_join(spaces, &hi, 4, &lo, 4);
    assert_eq!(fc.check_input_join(1, true, 4, 4, &w.view()), model_says);

    // a locked prototype cannot join its parameters
    let mut locked = FuncCallSpecs::new(op, Address::invalid());
    *locked.proto_mut() = proto_with(&mut w, "__model1", void, &[int4], &["a"]);
    locked.active_input_mut().register_trial(w.arch.spaces(), hi, 4);
    locked.active_input_mut().register_trial(w.arch.spaces(), lo, 4);
    let err = locked.do_input_join(1, true, &mut w.env()).unwrap_err();
    assert!(err.to_string().contains("locked function prototype"));

    // an unlocked one joins two trials into one, whose size is the sum, in the join space
    // unless the registers are contiguous (then the start of the containing range)
    fc.do_input_join(1, true, &mut w.env()).unwrap();
    assert_eq!(fc.active_input().num_trials(), 1);
    let joined = fc.active_input().trial(0);
    assert_eq!(joined.size(), 8);
    assert!(joined.is_used() && joined.is_active());
    // nothing left to join
    assert!(fc.do_input_join(1, true, &mut w.env()).is_err());
}

#[test]
fn counting_calls_to_the_same_function() {
    let toy = toy();
    let w = World::new(&toy);
    let op = ops(1)[0];
    let entries = [ram(&w, 0x20), ram(&w, 0x10), Address::invalid(), ram(&w, 0x20), ram(&w, 0x20), Address::invalid()];
    let mut calls: Vec<FuncCallSpecs> = entries.iter().map(|e| FuncCallSpecs::new(op, *e)).collect();
    {
        let mut refs: Vec<&mut FuncCallSpecs> = calls.iter_mut().collect();
        FuncCallSpecs::count_matching_calls(&mut refs);
    }
    let counts: Vec<i32> = calls.iter().map(FuncCallSpecs::match_call_count).collect();
    assert_eq!(counts, [3, 1, 1, 3, 3, 1], "indirect calls are singletons");
    // an empty list and a list of one
    FuncCallSpecs::count_matching_calls(&mut []);
    let mut single = FuncCallSpecs::new(op, ram(&w, 8));
    FuncCallSpecs::count_matching_calls(&mut [&mut single]);
    assert_eq!(single.match_call_count(), 1);
    assert_eq!(FuncCallSpecs::compare_by_entry_address(&calls[1], &calls[0]), std::cmp::Ordering::Less);
}

#[test]
fn effects_of_a_stack_location_are_translated_to_the_callee() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (op, int4) = (ops(1)[0], w.t("int4"));
    let mut fc = FuncCallSpecs::new(op, Address::invalid());
    *fc.proto_mut() = proto_with(&mut w, "__model1", int4, &[], &[]);
    let v = w.view();
    // the return address is at stack offset 0 of the callee
    let ret = stack(0);
    assert_eq!(fc.proto().has_effect(&ret, 4, &v), EffectKind::ReturnAddress);
    // a registers is not translated
    assert_eq!(fc.has_effect_translate(&reg(&toy, "r11"), 4, &v), EffectKind::KilledByCall);
    // the stack offset at the call is unknown
    assert_eq!(fc.has_effect_translate(&stack(0x20), 4, &v), EffectKind::Unknown);
    fc.set_spacebase_offset(0x20);
    // the caller's stack+0x20 is the callee's stack+0
    assert_eq!(fc.has_effect_translate(&stack(0x20), 4, &v), EffectKind::ReturnAddress);
    assert_eq!(fc.has_effect_translate(&stack(0x10), 4, &v), EffectKind::Unknown);
    assert_eq!(w.arch.spaces().space(STACK).space_type(), SpaceType::SpaceBase);
}

#[test]
fn a_call_to_an_fspec_target_takes_the_other_calls_entry() {
    let toy = toy();
    let w = World::new(&toy);
    let mut slots = SlotMap::<CallSpecId, ()>::with_key();
    let other = slots.insert(());
    let fspec = w.arch.spaces().fspec_space().unwrap();
    let target = Address::new(fspec, fspec_offset(other));
    assert_eq!(call_spec_from_fspec_offset(target.offset), other);
    let spaces = w.arch.spaces();
    let entry = FuncCallSpecs::entry_from_call_input(&target, spaces, |id| (id == other).then(|| ram(&w, 0x777)));
    assert_eq!(entry, ram(&w, 0x777));
    // an ordinary target is its own entry
    let entry = FuncCallSpecs::entry_from_call_input(&ram(&w, 0x888), spaces, |_| None);
    assert_eq!(entry, ram(&w, 0x888));
}

#[test]
fn fspec_addresses_print_and_encode() {
    let toy = toy();
    let mut w = World::new(&toy);
    let op = ops(1)[0];
    let mut fc = FuncCallSpecs::new(op, ram(&w, 0x1000));

    // without a name: func_ and the entry address
    let mut s = String::new();
    fspec_print_raw(&mut s, w.arch.spaces(), &fc).unwrap();
    assert!(s.starts_with("func_0x") && s.ends_with("1000"), "{s}");
    fc.set_funcdata(Some(CalleeInfo { id: funcs(1)[0], address: ram(&w, 0x1000), display_name: "callee" })).unwrap();
    s.clear();
    fspec_print_raw(&mut s, w.arch.spaces(), &fc).unwrap();
    assert_eq!(s, "callee");

    // a valid entry: space and offset (and size)
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_ADDR).unwrap();
    fspec_encode_attributes(&mut e, w.arch.spaces(), &fc, Some(4)).unwrap();
    e.close_element(ELEM_ADDR).unwrap();
    let dec = decoder(&w, e.into_inner());
    let regs = w.arch.program();
    let v = VarnodeData::decode(&dec, w.arch.spaces_mut(), regs).unwrap();
    assert_eq!(v, VarnodeData::new(w.arch.default_data_space(), 0x1000, 4));

    // an invalid entry is the string "fspec"; the unsized overload writes no size
    let indirect = FuncCallSpecs::new(op, Address::invalid());
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_ADDR).unwrap();
    fspec_encode_attributes(&mut e, w.arch.spaces(), &indirect, None).unwrap();
    e.close_element(ELEM_ADDR).unwrap();
    let dec = decoder(&w, e.into_inner());
    dec.open_element().unwrap();
    assert_eq!(dec.get_next_attribute_id().unwrap(), ATTRIB_SPACE.id);
    assert_eq!(dec.read_string().unwrap(), "fspec");
    assert_eq!(dec.get_next_attribute_id().unwrap(), 0);
    // and the unsized overload of a valid entry has no size attribute
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_ADDR).unwrap();
    fspec_encode_attributes(&mut e, w.arch.spaces(), &fc, None).unwrap();
    e.close_element(ELEM_ADDR).unwrap();
    let dec = decoder(&w, e.into_inner());
    let regs = w.arch.program();
    let v = VarnodeData::decode(&dec, w.arch.spaces_mut(), regs).unwrap();
    assert_eq!(v.size, 0);
    // the space manager itself still refuses to encode a fspec address
    let fspec = w.arch.spaces().fspec_space().unwrap();
    let mut e = PackedEncode::new(Vec::new());
    assert!(w.arch.spaces().encode_attributes(&mut e, fspec, 1, None).is_err());
}

#[test]
fn fspec_offsets_round_trip_through_the_arena() {
    let mut arena: SlotMap<CallSpecId, u32> = SlotMap::with_key();
    let ids: Vec<CallSpecId> = (0..5).map(|i| arena.insert(i)).collect();
    for (i, id) in ids.iter().enumerate() {
        let off = fspec_offset(*id);
        assert_ne!(off, 0);
        assert_eq!(call_spec_from_fspec_offset(off), *id);
        assert_eq!(arena[call_spec_from_fspec_offset(off)], i as u32);
    }
    arena.remove(ids[2]);
    let reused = arena.insert(99);
    assert_ne!(fspec_offset(reused), fspec_offset(ids[2]), "a freed slot's id is not reused");
}
