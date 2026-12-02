//! `SubvariableFlow`.

use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::fspec::tests::toy::{a, REG};
use crate::decompiler::core::subflow::SubvariableFlow;
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::fx::fx;

/// `t1 = a & 0xff; t2 = SUBPIECE(t1, 0)`: the low byte of `a` is a logical value.
#[test]
fn masked_value_is_shrunk_to_one_byte() {
    let t = toy();
    let mut f = fx(&t);
    let va = f.inp(4);
    let c = f.c(4, 0xff);
    let (and_op, t1) = f.op(CpuiIntAnd, 4, &[va, c]);
    let (sp, t2) = f.subpiece(1, t1, 0);
    f.user(t2);
    f.consume(va, 0xff);
    f.consume(t1, 0xff);
    let before = f.num_varnodes();

    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, va, 0xff, false, false, false)).unwrap();
    assert_eq!((flow.flow_size(), flow.bit_size()), (1, 8));
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    // tracing changes nothing
    assert_eq!(f.num_varnodes(), before);
    f.verify();

    flow.do_replacement(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();

    // the SUBPIECE that plucked the byte out is a COPY of the new one-byte value
    assert_eq!(f.code(sp), CpuiCopy);
    let ins = f.ins(sp);
    assert_eq!(ins.len(), 1);
    assert_eq!(f.size(ins[0]), 1);
    let new_and = f.def(ins[0]);
    assert_ne!(new_and, and_op);
    assert_eq!(f.code(new_and), CpuiIntAnd);
    let and_ins = f.ins(new_and);
    assert_eq!((f.size(and_ins[0]), f.size(and_ins[1])), (1, 1));
    assert_eq!(f.val(and_ins[1]), 0xff);
    // the new input keeps the register storage of the low byte
    assert!(f.is_input(and_ins[0]));
    assert_eq!(f.addr(and_ins[0]), a(REG, 0x1000));
    // the original op is kept (dead code removal takes care of it)
    assert!(!f.is_dead(and_op));
}

/// A left shift of the logical byte carries the logical value on with a different position.
#[test]
fn shifted_logical_value_flows_through_a_copy() {
    let t = toy();
    let mut f = fx(&t);
    let va = f.inp(4);
    let c = f.c(4, 0xff);
    let (_, t1) = f.op(CpuiIntAnd, 4, &[va, c]);
    let eight = f.c(4, 8);
    let (_, sh) = f.op(CpuiIntLeft, 4, &[t1, eight]);
    let (sp_hi, hi) = f.subpiece(1, sh, 1);
    let (sp_lo, lo) = f.subpiece(1, t1, 0);
    f.user(hi);
    f.user(lo);
    f.consume(va, 0xff);
    f.consume(t1, 0xff | 0xff00);
    f.consume(sh, 0xff00);

    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, va, 0xff, false, false, false)).unwrap();
    // t1 is consumed at 0xff00 as well, so the logical byte is not alone in it
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());

    f.consume(t1, 0xff);
    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, va, 0xff, false, false, false)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.do_replacement(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();

    // both SUBPIECEs read the logical byte now
    for sp in [sp_hi, sp_lo] {
        assert_eq!(f.code(sp), CpuiCopy);
        assert_eq!(f.size(f.ins(sp)[0]), 1);
    }
    // the high one is reached through a COPY that models the shift
    let hi_src = f.ins(sp_hi)[0];
    let copy = f.def(hi_src);
    assert_eq!(f.code(copy), CpuiCopy);
    let lo_src = f.ins(sp_lo)[0];
    assert_eq!(f.ins(copy)[0], lo_src);
}

/// Logical values merged by a `MULTIEQUAL`, combined with `INT_OR`, and copied.
#[test]
fn flow_through_multiequal_or_and_copy() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y, z) = (f.inp(4), f.inp(4), f.inp(4));
    let (m1, m2, m3) = (f.c(4, 0xff), f.c(4, 0xff), f.c(4, 0xff));
    let (_, ax) = f.op(CpuiIntAnd, 4, &[x, m1]);
    let (_, ay) = f.op(CpuiIntAnd, 4, &[y, m2]);
    let (_, az) = f.op(CpuiIntAnd, 4, &[z, m3]);
    let (mop, mv) = f.op(CpuiMultiequal, 4, &[ax, ay]);
    let (_, cv) = f.op(CpuiCopy, 4, &[mv]);
    let (_, ov) = f.op(CpuiIntOr, 4, &[cv, az]);
    let (sp, bytev) = f.subpiece(1, ov, 0);
    f.user(bytev);
    for v in [x, y, z, ax, ay, az, mv, cv, ov] {
        f.consume(v, 0xff);
    }

    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, ax, 0xff, false, false, false)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.do_replacement(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();

    assert_eq!(f.code(sp), CpuiCopy);
    let or_new = f.def(f.ins(sp)[0]);
    assert_eq!(f.code(or_new), CpuiIntOr);
    assert_eq!(f.ins(or_new).iter().map(|&v| f.size(v)).collect::<Vec<_>>(), [1, 1]);
    // its first input is the COPY of a one-byte MULTIEQUAL of two one-byte ANDs
    let copy_new = f.def(f.ins(or_new)[0]);
    assert_eq!(f.code(copy_new), CpuiCopy);
    let meq_new = f.def(f.ins(copy_new)[0]);
    assert_ne!(meq_new, mop);
    assert_eq!(f.code(meq_new), CpuiMultiequal);
    for v in f.ins(meq_new) {
        assert_eq!(f.size(v), 1);
        assert_eq!(f.code(f.def(v)), CpuiIntAnd);
    }
}

/// A flow that reaches an operation it cannot express on the logical value is abandoned, and nothing
/// has been modified.
#[test]
fn unsupported_use_aborts_the_trace_without_changes() {
    let t = toy();
    let mut f = fx(&t);
    let va = f.inp(4);
    let c = f.c(4, 0xff);
    let (_, t1) = f.op(CpuiIntAnd, 4, &[va, c]);
    let (_, t2) = f.subpiece(1, t1, 0);
    f.user(t2);
    // a use that cannot be carried: a subtraction needs the whole value
    let other = f.inp(4);
    let (_, d) = f.op(CpuiIntSub, 4, &[t1, other]);
    f.user(d);
    f.consume(va, 0xff);
    f.consume(t1, 0xff);
    let (codes, nvn) = (f.codes(), f.num_varnodes());

    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, va, 0xff, false, false, false)).unwrap();
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    assert_eq!((f.codes(), f.num_varnodes()), (codes, nvn));
    f.verify();
}

/// A trace with no terminal patch changes nothing, so it is not a transform (`pullcount == 0`), and
/// requests that cannot name a logical variable are rejected.
#[test]
fn degenerate_requests_do_not_trace() {
    let t = toy();
    let mut f = fx(&t);
    let va = f.inp(8);
    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, va, 0, false, false, false)).unwrap();
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    // 64 logical bits need `big`
    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, va, u64::MAX, false, false, false)).unwrap();
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    // the logical bytes are all there is: the value is its own container, no terminal change is found
    let one = f.c(8, 1);
    let (_, vb) = f.op(CpuiIntAnd, 8, &[va, one]);
    f.user(vb);
    f.consume(va, 1);
    f.consume(vb, 1);
    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, va, 1, false, false, false)).unwrap();
    assert_eq!(flow.flow_size(), 1);
    let _ = f.trace(|fd, env| flow.do_trace(fd, env)).unwrap();
    f.verify();
}

/// A sign-extended logical value is traced with the sext restrictions: `SEXT(x4)` needs the whole
/// chain to be sign extensions.
#[test]
fn sign_extended_value_is_shrunk() {
    let t = toy();
    let mut f = fx(&t);
    let narrow = f.inp(2);
    let (_, ext) = f.op(CpuiIntSext, 4, &[narrow]);
    let (_, neg) = f.op(CpuiIntNegate, 4, &[ext]);
    let (sp, low) = f.subpiece(2, neg, 0);
    f.user(low);
    f.consume(ext, 0xffff_ffff);
    f.consume(neg, 0xffff_ffff);

    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, ext, 0xffff, true, true, false)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.do_replacement(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();
    // the SUBPIECE became a COPY of a 2-byte NEGATE of the narrow value
    assert_eq!(f.code(sp), CpuiCopy);
    let n = f.def(f.ins(sp)[0]);
    assert_eq!(f.code(n), CpuiIntNegate);
    assert_eq!(f.size(f.ins(n)[0]), 2);
    assert_eq!(f.size(f.out(n)), 2);
}

/// A zero extension is the root: the narrow input flows to the `SUBPIECE` that pulls it back out
/// (the shape `RuleSubvarZext` builds: root = the output, mask = the input's mask).
#[test]
fn zext_root_hands_the_narrow_input_to_the_pulling_subpiece() {
    let t = toy();
    let mut f = fx(&t);
    let small = f.inp(2);
    let (_, ext) = f.op(CpuiIntZext, 4, &[small]);
    let (sp, low) = f.subpiece(2, ext, 0);
    f.user(low);
    f.consume(ext, 0xffff);
    f.consume(small, 0xffff);

    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, ext, 0xffff, false, false, false)).unwrap();
    assert_eq!(flow.flow_size(), 2);
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.do_replacement(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();
    // SUBPIECE -> COPY of a new 2-byte value that is a copy of the narrow input
    assert_eq!(f.code(sp), CpuiCopy);
    let c = f.def(f.ins(sp)[0]);
    assert_eq!((f.code(c), f.size(f.out(c))), (CpuiCopy, 2));
    assert_eq!(f.ins(c)[0], small);
}

/// A returned logical value is patched into the `RETURN` (the return value is not locked).
#[test]
fn return_value_is_trimmed() {
    let t = toy();
    let mut f = fx(&t);
    let va = f.inp(4);
    let c = f.c(4, 0xff);
    let (_, t1) = f.op(CpuiIntAnd, 4, &[va, c]);
    f.consume(va, 0xff);
    f.consume(t1, 0xff);
    let target = f.c(4, 0x2000);
    let ret = f.op_noout(CpuiReturn, &[target, t1]);

    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, va, 0xff, false, false, false)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.do_replacement(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();
    assert_eq!(f.code(ret), CpuiReturn);
    let ins = f.ins(ret);
    assert_eq!(ins.len(), 2);
    assert_eq!(f.size(ins[1]), 1);
    assert_eq!(f.code(f.def(ins[1])), CpuiIntAnd);
    assert_eq!(f.size(ins[0]), 4); // the return address is untouched
}

/// A single bit that is tested against zero: `fl = COPY 0x40; t = fl & 0x40; c = (t != 0)`. The
/// comparison becomes a copy of the logical bit.
#[test]
fn single_bit_test_becomes_a_boolean_copy() {
    let t = toy();
    let mut f = fx(&t);
    let k = f.c(1, 0x40);
    let (_, fl) = f.op(CpuiCopy, 1, &[k]);
    let m = f.c(1, 0x40);
    let (_, t1) = f.op(CpuiIntAnd, 1, &[fl, m]);
    let zero = f.c(1, 0);
    let (neq, flag) = f.op(CpuiIntNotequal, 1, &[t1, zero]);
    f.user(flag);
    f.consume(t1, 0x40);
    f.fd.graph.ir.vbank[t1].set_nz_mask(0x40);

    let mut flow = f.trace(|fd, env| SubvariableFlow::new(fd, env, fl, 0x40, false, false, false)).unwrap();
    assert_eq!((flow.flow_size(), flow.bit_size()), (1, 1));
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.do_replacement(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();
    assert_eq!(f.code(neq), CpuiCopy);
    assert_eq!(f.ins(neq).len(), 1);
    let and_new = f.def(f.ins(neq)[0]);
    assert_eq!(f.code(and_new), CpuiIntAnd);
    let ins = f.ins(and_new);
    // the constants of the logical value are shifted down to bit 0
    assert_eq!(f.val(ins[1]), 1);
    assert_eq!(f.code(f.def(ins[0])), CpuiCopy);
    assert_eq!(f.val(f.ins(f.def(ins[0]))[0]), 1);
}
