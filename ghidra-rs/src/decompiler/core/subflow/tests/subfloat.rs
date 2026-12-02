//! `SubfloatFlow`.

use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::subflow::SubfloatFlow;
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::fx::fx;

/// `d = float8(a4); y = d + 1.0; z = float4(y)`: the whole computation is done in single precision.
#[test]
fn widening_then_narrowing_is_computed_in_single_precision() {
    let t = toy();
    let mut f = fx(&t);
    let a4 = f.inp(4);
    let (widen, d) = f.op(CpuiFloatFloat2float, 8, &[a4]);
    let one = f.c(8, 0x3ff0_0000_0000_0000); // 1.0
    let (add, y) = f.op(CpuiFloatAdd, 8, &[d, one]);
    let (narrow, z) = f.op(CpuiFloatFloat2float, 4, &[y]);
    f.user(z);
    let (codes, nvn) = (f.codes(), f.num_varnodes());

    let mut flow = f.trace(|fd, env| SubfloatFlow::new(fd, env, d, 4)).unwrap();
    assert_eq!(flow.precision(), 4);
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    assert_eq!((f.codes(), f.num_varnodes()), (codes, nvn)); // tracing changes nothing
    flow.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();

    // the conversion that widened is a COPY now, the old ops are gone
    assert!(f.is_dead(widen) && f.is_dead(add));
    // the narrowing op became a COPY of a 4-byte addition
    assert_eq!(f.code(narrow), CpuiCopy);
    let new_add = f.def(f.ins(narrow)[0]);
    assert_eq!((f.code(new_add), f.size(f.out(new_add))), (CpuiFloatAdd, 4));
    let ins = f.ins(new_add);
    assert_eq!((f.size(ins[0]), f.size(ins[1])), (4, 4));
    assert_eq!(f.val(ins[1]), 0x3f80_0000); // the constant converted to single precision
    let copy = f.def(ins[0]);
    assert_eq!(f.code(copy), CpuiCopy);
    assert_eq!(f.ins(copy)[0], a4);
}

#[test]
fn comparison_with_a_converted_constant_terminates_the_flow() {
    let t = toy();
    let mut f = fx(&t);
    let a4 = f.inp(4);
    let (_, d) = f.op(CpuiFloatFloat2float, 8, &[a4]);
    let two = f.c(8, 0x4000_0000_0000_0000); // 2.0
    let (cmp, flag) = f.op(CpuiFloatLess, 1, &[d, two]);
    f.user(flag);

    let mut flow = f.trace(|fd, env| SubfloatFlow::new(fd, env, d, 4)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();
    assert_eq!(f.code(cmp), CpuiFloatLess);
    let ins = f.ins(cmp);
    assert_eq!((f.size(ins[0]), f.size(ins[1])), (4, 4));
    assert_eq!(f.val(ins[1]), 0x4000_0000);
}

/// A genuine double operand cannot be narrowed along with the widened single, so the trace is refused.
#[test]
fn full_precision_input_blocks_the_flow() {
    let t = toy();
    let mut f = fx(&t);
    let x8 = f.inp(8);
    let a4 = f.inp(4);
    let (_, d) = f.op(CpuiFloatFloat2float, 8, &[a4]);
    // an addition of the widened value and a genuine double
    let (_, sum) = f.op(CpuiFloatAdd, 8, &[d, x8]);
    let (_, z) = f.op(CpuiFloatFloat2float, 4, &[sum]);
    f.user(z);
    let (codes, nvn) = (f.codes(), f.num_varnodes());

    let mut flow = f.trace(|fd, env| SubfloatFlow::new(fd, env, d, 4)).unwrap();
    // an 8-byte input is not a piece of anything: set_replacement refuses it
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    assert_eq!((f.codes(), f.num_varnodes()), (codes, nvn));
    f.verify();
}

/// There must be a terminating op, and a root of an unsupported size has no flow.
#[test]
fn no_terminator_and_unsupported_precision() {
    let t = toy();
    let mut f = fx(&t);
    let a4 = f.inp(4);
    let (_, d) = f.op(CpuiFloatFloat2float, 8, &[a4]);
    let (_, n) = f.op(CpuiFloatNeg, 8, &[d]);
    f.user(n); // the negated double escapes into integer code
    let mut flow = f.trace(|fd, env| SubfloatFlow::new(fd, env, d, 4)).unwrap();
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());

    // no 3-byte format exists
    let mut flow = f.trace(|fd, env| SubfloatFlow::new(fd, env, d, 3)).unwrap();
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    f.verify();
}
