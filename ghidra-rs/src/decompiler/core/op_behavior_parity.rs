//! Differential tests of [`OpBehavior`](super::op_behavior::OpBehavior) against the Java port in
//! `crate::pcode::opbehavior`.
//!
//! The C++ semantics decide; these tests pin where the two implementations agree (on every
//! in-range input at sizes 1, 2, 4 and 8) and document, as assertions, where they intentionally
//! do not. See `docs/decompiler-shapes.md`.

use super::address::calc_mask;
use super::op_behavior::OpBehavior;
use crate::decompiler::opcodes::op_code::OpCode;
use crate::decompiler::opcodes::op_code::OpCode::*;
use crate::pcode::opbehavior as j;
use crate::pcode::opbehavior::{BinaryOpBehavior, UnaryOpBehavior};

type BinJava = Box<dyn Fn(i32, i32, i64, i64) -> i64>;
type UnJava = Box<dyn Fn(i32, i32, i64) -> i64>;

fn bin<T: BinaryOpBehavior + 'static>(t: T) -> BinJava {
    Box::new(move |so, si, a, b| t.evaluate_binary_i64(so, si, a, b))
}

fn un<T: UnaryOpBehavior + 'static>(t: T) -> UnJava {
    Box::new(move |so, si, a| t.evaluate_unary_i64(so, si, a))
}

/// Boundary values of a `size`-byte integer.
fn samples(size: i32) -> Vec<u64> {
    let m = calc_mask(size);
    let min = 1u64 << (size * 8 - 1);
    let mut v = vec![
        0,
        1,
        2,
        3,
        7,
        m,
        m - 1,
        m >> 1,
        min,
        min + 1,
        0x5555_5555_5555_5555 & m,
        0xaaaa_aaaa_aaaa_aaaa & m,
        0x1234_5678_9abc_def0 & m,
    ];
    v.sort_unstable();
    v.dedup();
    v
}

fn cpp_bin(op: OpCode, so: i32, si: i32, a: u64, b: u64) -> Option<u64> {
    OpBehavior::for_opcode(op, None).unwrap().evaluate_binary(so, si, a, b).ok()
}

fn cpp_un(op: OpCode, so: i32, si: i32, a: u64) -> u64 {
    OpBehavior::for_opcode(op, None).unwrap().evaluate_unary(so, si, a).unwrap()
}

#[test]
fn binary_ops_agree_on_in_range_inputs() {
    let ops: Vec<(OpCode, BinJava, bool)> = vec![
        (CpuiIntAdd, bin(j::OpBehaviorIntAdd::new()), false),
        (CpuiIntSub, bin(j::OpBehaviorIntSub::new()), false),
        (CpuiIntMult, bin(j::OpBehaviorIntMult::new()), false),
        (CpuiIntEqual, bin(j::OpBehaviorEqual::new()), false),
        (CpuiIntNotequal, bin(j::OpBehaviorNotEqual::new()), false),
        (CpuiIntLess, bin(j::OpBehaviorIntLess::new()), false),
        (CpuiIntLessequal, bin(j::OpBehaviorIntLessEqual::new()), false),
        (CpuiIntSless, bin(j::OpBehaviorIntSless::new()), false),
        (CpuiIntSlessequal, bin(j::OpBehaviorIntSlessEqual::new()), false),
        (CpuiIntXor, bin(j::OpBehaviorIntXor::new()), false),
        (CpuiIntAnd, bin(j::OpBehaviorIntAnd::new()), false),
        (CpuiIntOr, bin(j::OpBehaviorIntOr::new()), false),
        (CpuiIntCarry, bin(j::OpBehaviorIntCarry::new()), false),
        (CpuiIntScarry, bin(j::OpBehaviorIntScarry::new()), false),
        (CpuiIntSborrow, bin(j::OpBehaviorIntSborrow::new()), false),
        (CpuiIntLeft, bin(j::OpBehaviorIntLeft::new()), false),
        (CpuiIntRight, bin(j::OpBehaviorIntRight::new()), false),
        (CpuiIntSright, bin(j::OpBehaviorIntSright::new()), false),
        (CpuiIntDiv, bin(j::OpBehaviorIntDiv::new()), true),
        (CpuiIntRem, bin(j::OpBehaviorIntRem::new()), true),
        (CpuiIntSdiv, bin(j::OpBehaviorIntSdiv::new()), true),
        (CpuiIntSrem, bin(j::OpBehaviorIntSrem::new()), true),
    ];
    let mut checked = 0;
    for size in [1, 2, 4, 8] {
        let mut vals = samples(size);
        // shift amounts, from 0 to beyond the word size
        vals.extend(0..=70u64);
        vals.sort_unstable();
        vals.dedup();
        for (op, java, nonzero) in &ops {
            for &a in &samples(size) {
                for &b in &vals {
                    if *nonzero && b == 0 {
                        continue;
                    }
                    let is_shift = matches!(op, CpuiIntLeft | CpuiIntRight | CpuiIntSright);
                    if !is_shift && b > calc_mask(size) {
                        continue; // only shifts take a free-standing amount
                    }
                    let cpp = cpp_bin(*op, size, size, a, b).expect("evaluates");
                    let jv = java(size, size, a as i64, b as i64);
                    assert_eq!(cpp as i64, jv, "{op:?} size {size} a={a:#x} b={b:#x}");
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 5_000, "only {checked} cases");
}

#[test]
fn unary_ops_agree_on_in_range_inputs() {
    let ops: Vec<(OpCode, UnJava)> = vec![
        (CpuiInt2comp, un(j::OpBehaviorInt2Comp::new())),
        (CpuiIntNegate, un(j::OpBehaviorIntNegate::new())),
        (CpuiPopcount, un(j::OpBehaviorPopcount::new())),
        (CpuiLzcount, un(j::OpBehaviorLzcount::new())),
    ];
    for size in [1, 2, 4, 8] {
        for (op, java) in &ops {
            for &a in &samples(size) {
                let cpp = cpp_un(*op, size, size, a);
                assert_eq!(cpp as i64, java(size, size, a as i64), "{op:?} size {size} a={a:#x}");
            }
        }
    }
    // extensions across sizes
    let sext = un(j::OpBehaviorIntSext::new());
    let zext = un(j::OpBehaviorIntZext::new());
    for (si, so) in [(1, 2), (1, 4), (1, 8), (2, 4), (2, 8), (4, 8)] {
        for &a in &samples(si) {
            assert_eq!(
                cpp_un(CpuiIntSext, so, si, a) as i64,
                sext(so, si, a as i64),
                "sext {si}->{so} {a:#x}"
            );
            assert_eq!(
                cpp_un(CpuiIntZext, so, si, a) as i64,
                zext(so, si, a as i64),
                "zext {si}->{so} {a:#x}"
            );
        }
    }
}

#[test]
fn subpiece_agrees_for_offsets_inside_the_word() {
    let java = bin(j::OpBehaviorSubpiece::new());
    for (so, si) in [(1, 2), (1, 4), (2, 4), (4, 8), (1, 8)] {
        for &a in &samples(si) {
            for off in 0..si as u64 {
                assert_eq!(
                    cpp_bin(CpuiSubpiece, so, si, a, off).unwrap() as i64,
                    java(so, si, a as i64, off as i64),
                    "subpiece {si}->{so} off {off} {a:#x}"
                );
            }
        }
    }
}

// ---- intentional differences ----

/// C++ yields zero for a byte offset of 8 or more; Java shifts modulo 64.
#[test]
fn difference_subpiece_offset_beyond_a_word() {
    let java = bin(j::OpBehaviorSubpiece::new());
    assert_eq!(cpp_bin(CpuiSubpiece, 1, 8, u64::MAX, 8), Some(0));
    assert_eq!(java(1, 8, -1, 8), 0xff);
}

/// `PIECE`: both compute `in1 << (8 * low_size) | in2`, but C++ is told the size of the high
/// piece (`sizein`) and derives the shift as `sizeout - sizein`; Java is told the size of the
/// low piece. The same evaluation is expressed with different `sizein` arguments.
#[test]
fn difference_piece_size_convention() {
    let java = bin(j::OpBehaviorPiece::new());
    // 0xab:1 concatenated with 0xcd:2 (low piece is 2 bytes)
    assert_eq!(cpp_bin(CpuiPiece, 3, 1, 0xab, 0xcd), Some(0xab_00cd));
    assert_eq!(java(3, 2, 0xab, 0xcd), 0xab_00cd);
    // using the other convention gives a different answer
    assert_ne!(cpp_bin(CpuiPiece, 3, 2, 0xab, 0xcd), Some(0xab_00cd));
}

/// `INT_RIGHT`: C++ masks the value and bounds the shift by the *output* size; Java bounds it by
/// the input size and does not mask. They agree whenever input and output sizes are equal and
/// the value is in range.
#[test]
fn difference_int_right_size_roles() {
    let java = bin(j::OpBehaviorIntRight::new());
    // sizeout 1, sizein 4: C++ cuts the value to one byte first
    assert_eq!(cpp_bin(CpuiIntRight, 1, 4, 0xff00, 4), Some(0));
    assert_eq!(java(1, 4, 0xff00, 4), 0xf0);
    // a shift of 8 with sizeout 1: C++ returns 0, Java (bound = 4 bytes) shifts
    assert_eq!(cpp_bin(CpuiIntRight, 1, 4, 0xff00, 8), Some(0));
    assert_eq!(java(1, 4, 0xff00, 8), 0xff);
}

/// `INT_LEFT`: C++ bounds the shift by the output size, Java by the input size.
#[test]
fn difference_int_left_size_roles() {
    let java = bin(j::OpBehaviorIntLeft::new());
    assert_eq!(cpp_bin(CpuiIntLeft, 4, 1, 1, 8), Some(0x100));
    assert_eq!(java(4, 1, 1, 8), 0); // Java: 8 >= 8*sizein
}

/// `INT_DIV` of an out-of-range dividend: Java masks the quotient to the output size, C++
/// returns the exact quotient.
#[test]
fn difference_int_div_masks_in_java() {
    let java = bin(j::OpBehaviorIntDiv::new());
    assert_eq!(cpp_bin(CpuiIntDiv, 1, 4, 0x1000, 1), Some(0x1000));
    assert_eq!(java(1, 4, 0x1000, 1), 0);
}

/// A zero denominator: C++ returns an `EvaluationError`; Java panics (or yields 0 for
/// `INT_DIV`).
#[test]
fn difference_division_by_zero_is_an_error_not_a_panic() {
    for op in [CpuiIntDiv, CpuiIntSdiv, CpuiIntRem, CpuiIntSrem] {
        assert!(cpp_bin(op, 4, 4, 5, 0).is_none(), "{op:?}");
    }
    assert_eq!(bin(j::OpBehaviorIntDiv::new())(4, 4, 5, 0), 0);
}
