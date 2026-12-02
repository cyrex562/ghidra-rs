//! `JumpAssisted` (D24a): a `<jumpassist>` user-op whose p-code scripts give the addresses.
//!
//! The toy machine has a user-op `jmp`; its `addr_pcode` script computes `idx * 0x100 + 0x1100`
//! and its `default_pcode` script gives 0x1400. The switch is
//!
//! ```text
//! B:  addr = CALLOTHER jmp, idx, #size
//!     BRANCHIND addr
//! ```

use crate::decompiler::core::fspec::tests::funcproto::spec;
use crate::decompiler::core::fspec::tests::toy::{build, Enc, UNIQ};
use crate::decompiler::core::inject::InjectContext;
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::SpaceId;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;

use super::*;

fn raw(opc: OpCode, out: VarnodeData, ins: &[VarnodeData], at: Address, i: u32) -> PcodeOpRaw {
    let mut op = PcodeOpRaw::new(OpBehavior::for_opcode(opc, None).unwrap());
    op.set_output(Some(out));
    for v in ins {
        op.add_input(*v);
    }
    op.set_seq_num(at, i);
    op
}

fn konst(v: u64, size: u32) -> VarnodeData {
    VarnodeData::new(SpaceId::CONSTANT, v, size)
}

/// `jmp_index2addr`: `addr = idx * 0x100 + 0x1100`; `jmp_defaultaddr`: `addr = 0x1400`.
fn scripts(name: &str, ctx: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
    let at = ctx.base_addr;
    match name {
        "jmp_index2addr" => {
            let (idx, out) = (ctx.input_list[0], ctx.output[0]);
            let tmp = VarnodeData::new(UNIQ, 0x100, 4);
            Ok(vec![
                raw(OpCode::CpuiIntMult, tmp, &[idx, konst(0x100, 4)], at, 0),
                raw(OpCode::CpuiIntAdd, out, &[tmp, konst(0x1100, 4)], at, 1),
            ])
        }
        "jmp_defaultaddr" => Ok(vec![raw(OpCode::CpuiCopy, ctx.output[0], &[konst(0x1400, 4)], at, 0)]),
        _ => Err(crate::decompiler::core::error::CoreError::low(format!("Could not retrieve injection: {name}"))),
    }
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

/// The toy machine with a user-op `jmp` described by a `<jumpassist>`: two scripts, each with the
/// parameters the pseudo-op passes (the index and the number of entries).
fn assisted_toy() -> Toy {
    let mut t = build(false, false, spec);
    t.injects = Some(scripts);
    t.userops = &["jmp"];
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_PROCESSOR_SPEC).unwrap();
    e.open_element(ELEM_JUMPASSIST).unwrap();
    e.write_string(ATTRIB_NAME, "jmp").unwrap();
    e.open_element(ELEM_ADDR_PCODE).unwrap();
    param(&mut e, ELEM_INPUT, "idx", 4);
    param(&mut e, ELEM_INPUT, "size", 4);
    param(&mut e, ELEM_OUTPUT, "addr", 4);
    body(&mut e);
    e.close_element(ELEM_ADDR_PCODE).unwrap();
    e.open_element(ELEM_DEFAULT_PCODE).unwrap();
    param(&mut e, ELEM_INPUT, "idx", 4);
    param(&mut e, ELEM_INPUT, "size", 4);
    param(&mut e, ELEM_OUTPUT, "addr", 4);
    body(&mut e);
    e.close_element(ELEM_DEFAULT_PCODE).unwrap();
    e.close_element(ELEM_JUMPASSIST).unwrap();
    e.close_element(ELEM_PROCESSOR_SPEC).unwrap();
    t.pspec = e.into_inner();
    t
}

/// `B: addr = CALLOTHER jmp, idx, #size ; BRANCHIND addr` with `size` case blocks and a default.
fn assisted_switch(f: &mut Fx<'_>, size: u64) -> (Sw, OpId) {
    let b = f.block(0x1000);
    let cases: Vec<BlockId> = (0..size).map(|i| f.block(0x1100 + 0x100 * i)).collect();
    let dflt = f.block(0x1400);
    let idx = f.input("r0");
    let id = f.w.arch.userops().op_by_name("jmp").unwrap().index() as u64;
    let idc = f.constant(4, id);
    let szc = f.constant(4, size);
    let (assist, out) = emit(f, b, 0x1000, OpCode::CpuiCallother, &[idc, idx, szc], Some(4));
    let (br, _) = emit(f, b, 0x1004, OpCode::CpuiBranchind, &[out.unwrap()], None);
    for (i, &c) in cases.iter().enumerate() {
        emit_return(f, c, 0x1100 + 0x100 * i as u64);
    }
    emit_return(f, dflt, 0x1400);
    for &c in cases.iter().chain([&dflt]) {
        link(f, b, c);
    }
    start(f, b);
    (Sw { guard: b, switch: b, cases, default: Some(dflt), idx, cbranch: br, br }, assist)
}

#[test]
fn jump_assisted_runs_the_scripts_for_addresses_and_labels_and_folds_the_pseudo_op_away() {
    let toy = assisted_toy();
    let mut f = fx(&toy);
    let (s, assist) = assisted_switch(&mut f, 3);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    f.check();
    assert_eq!(model_kind(&f, i), "assisted");
    // three indices and the default address last
    assert_eq!(addresses(&f, i), vec![0x1100, 0x1200, 0x1300, 0x1400]);
    assert_eq!(f.fd.jump_table(i).unwrap().model().unwrap().table_size(), 4);
    switch_over(&mut f, i);
    labels(&mut f, i);
    // no case script: the index is the label; the default has none
    assert_eq!(label_list(&f, i), vec![0, 1, 2, NO_LABEL]);
    let mut env = f.w.env();
    f.fd.with_jump_table(i, |fd, jt| {
        jt.fold_in_normalization(fd, &mut env).unwrap();
        // the last block is the default
        assert!(jt.fold_in_guards(fd, &mut env).unwrap());
        assert!(!jt.fold_in_guards(fd, &mut env).unwrap());
    })
    .unwrap();
    assert_eq!(f.fd.jump_table(i).unwrap().default_block(), Some(3));
    // the BRANCHIND reads the switch variable and the pseudo-op is gone
    assert_eq!(f.fd.graph.ir.obank[s.br].input(0), Some(s.idx));
    assert!(f.fd.graph.ir.obank[assist].is_dead());
    f.check();
}

#[test]
fn a_table_larger_than_the_architecture_allows_is_not_a_model() {
    let toy = assisted_toy();
    let mut f = fx(&toy);
    let (s, _) = assisted_switch(&mut f, 3);
    f.w.arch.set_max_jumptable_size(2);
    let i = table_for(&mut f, &s);
    let err = recover(&mut f, i).unwrap_err();
    assert!(err.to_string().contains("Too many branches"), "{err}");
}

#[test]
fn the_scripts_must_take_the_parameters_of_the_pseudo_op() {
    let toy = assisted_toy();
    let mut f = fx(&toy);
    let (s, assist) = assisted_switch(&mut f, 3);
    // one parameter more than the scripts declare
    let extra = f.constant(4, 9);
    let n = f.fd.graph.ir.obank[assist].num_input();
    f.fd.op_insert_input(&mut f.w.env(), assist, extra, n).unwrap();
    let i = table_for(&mut f, &s);
    let err = recover(&mut f, i).unwrap_err();
    assert!(err.to_string().contains("wrong number of parameters"), "{err}");
}
