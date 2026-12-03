//! Tests of [`CircleRange`]: the whole of `unittests/testcirclerange.cc`, plus tests of the
//! parts of the class that file does not reach.
//!
//! The C++ tests check each range operation against a brute-force model: the range is expanded
//! to its list of elements, the operation is applied element by element through the
//! [`OpBehavior`] (or set intersection/union), and the resulting set is compared with the
//! range the operation produced. [`CircleRangeTest`] is that model.

use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::opcodes::op_code::OpCode;
use std::collections::BTreeSet;

use super::circle_range::{CircleRange, RangeComparison};

fn behavior(opc: OpCode) -> OpBehavior {
    OpBehavior::for_opcode(opc, None).expect("opcode has a behavior")
}

/// The explicit set of elements of a range (`CircleRangeTest`).
struct CircleRangeTest {
    elements: Vec<u64>,
    mask: u64,
    bytes: i32,
}

impl CircleRangeTest {
    fn with_bytes(b: i32) -> CircleRangeTest {
        CircleRangeTest { elements: Vec::new(), mask: calc_mask(b), bytes: b }
    }

    fn from_range(range: &CircleRange) -> CircleRangeTest {
        let mask = range.get_mask();
        let mut elements = Vec::new();
        if !range.is_empty() {
            let mut start = range.get_min();
            loop {
                elements.push(start);
                if !range.get_next(&mut start) {
                    break;
                }
            }
        }
        let temp = mask.wrapping_add(1);
        let bytes = if temp == 0 {
            8
        } else {
            let mut t = temp;
            let mut b = -1;
            while t != 0 {
                t >>= 1;
                b += 1;
            }
            b / 8
        };
        CircleRangeTest { elements, mask, bytes }
    }

    /// Recover (start, stop, step) of the element set if it forms a circular range.
    fn get_start_stop_step(&mut self) -> Option<(u64, u64, i32)> {
        if self.elements.is_empty() {
            return Some((0, 0, 1));
        }
        self.elements.sort_unstable();
        self.elements.dedup();
        let el = &self.elements;
        let mask = self.mask;
        let last = *el.last().unwrap();
        if last > mask {
            return None;
        }
        if el.len() == 1 {
            return Some((el[0], el[0].wrapping_add(1) & mask, 1));
        }
        if el.len() == 2 {
            let diff = el[0].wrapping_sub(el[1]) & mask;
            if diff == 1 || diff == 2 || diff == 4 || diff == 8 {
                let start = el[1];
                return Some((start, start.wrapping_add(diff).wrapping_add(diff) & mask, diff as i32));
            }
        }
        let mut bigpos: i32 = -1;
        let mut biggest1 = 0u64;
        let mut biggest2 = 0u64;
        for i in 1..el.len() {
            let diff = el[i].wrapping_sub(el[i - 1]);
            if diff >= biggest1 {
                if diff > biggest1 {
                    biggest2 = biggest1;
                    biggest1 = diff;
                    bigpos = i as i32;
                }
            } else if diff > biggest2 {
                biggest2 = diff;
            }
        }
        if biggest1 == 0 {
            return None;
        }
        if biggest2 == 0 {
            let step = biggest1 as i32;
            return Some((el[0], last.wrapping_add(step as u64) & mask, step));
        }
        let (mut count1, mut count3) = (0, 0);
        for i in 1..el.len() {
            let diff = el[i].wrapping_sub(el[i - 1]);
            if diff == biggest1 {
                count1 += 1;
            } else if diff != biggest2 {
                count3 += 1;
            }
        }
        if count3 > 0 || count1 > 1 {
            return None;
        }
        let step = biggest2 as i32;
        let mut tmp = last.wrapping_add(step as u64);
        if tmp <= mask {
            return None;
        }
        tmp = tmp.wrapping_sub(mask.wrapping_add(1));
        if tmp != el[0] {
            return None;
        }
        let bigpos = bigpos as usize;
        Some((el[bigpos], el[bigpos - 1].wrapping_add(step as u64), step))
    }

    fn test_equal(&mut self, valid: bool, range: &CircleRange) -> bool {
        if self.elements.is_empty() {
            return range.is_empty();
        } else if range.is_empty() {
            return false;
        }
        let testvalid = self.get_start_stop_step();
        if testvalid.is_some() != valid {
            return false;
        }
        let Some((start, stop, step)) = testvalid else {
            return true;
        };
        start == range.get_min() && stop == range.get_end() && step == range.get_step()
    }

    fn set_intersect(&mut self, op2: &CircleRangeTest) {
        let a: BTreeSet<u64> = self.elements.iter().copied().collect();
        let b: BTreeSet<u64> = op2.elements.iter().copied().collect();
        self.elements = a.intersection(&b).copied().collect();
    }

    fn set_union(&mut self, op2: &CircleRangeTest) {
        let a: BTreeSet<u64> = self.elements.iter().copied().collect();
        let b: BTreeSet<u64> = op2.elements.iter().copied().collect();
        self.elements = a.union(&b).copied().collect();
    }

    fn push_unary(&mut self, opc: OpCode, outsize: i32) {
        let b = behavior(opc);
        for e in &mut self.elements {
            *e = b.evaluate_unary(outsize, self.bytes, *e).expect("evaluate");
        }
        if outsize != self.bytes {
            self.bytes = outsize;
            self.mask = calc_mask(outsize);
        }
    }

    fn push_binary(&mut self, opc: OpCode, outsize: i32, in1: &CircleRangeTest, in2: &CircleRangeTest) {
        let b = behavior(opc);
        self.elements.clear();
        for &x in &in1.elements {
            for &y in &in2.elements {
                self.elements.push(b.evaluate_binary(outsize, in1.bytes, x, y).expect("evaluate"));
            }
        }
        if outsize != self.bytes {
            self.bytes = outsize;
            self.mask = calc_mask(outsize);
        }
    }

    fn pullback_unary(&mut self, opc: OpCode, insize: i32) {
        let b = behavior(opc);
        let res: Vec<u64> = self
            .elements
            .iter()
            .filter_map(|&e| b.recover_input_unary(self.bytes, e, insize).ok())
            .collect(); // an error means the output is not in range
        self.elements = res;
        if insize != self.bytes {
            self.bytes = insize;
            self.mask = calc_mask(insize);
        }
    }

    fn pullback_binary(&mut self, opc: OpCode, slot: i32, val: u64) {
        let b = behavior(opc);
        let res: Vec<u64> = self
            .elements
            .iter()
            .filter_map(|&e| b.recover_input_binary(slot, self.bytes, e, self.bytes, val).ok())
            .collect();
        self.elements = res;
    }
}

fn test_intersect(start1: u64, stop1: u64, start2: u64, stop2: u64, step: i32, bytes: i32) -> bool {
    let mut range1 = CircleRange::new(start1, stop1, bytes, step);
    let range2 = CircleRange::new(start2, stop2, bytes, step);
    let mut t1 = CircleRangeTest::from_range(&range1);
    let t2 = CircleRangeTest::from_range(&range2);
    let ok = range1.intersect(&range2);
    t1.set_intersect(&t2);
    t1.test_equal(ok, &range1)
}

fn test_union(start1: u64, stop1: u64, start2: u64, stop2: u64, step: i32, bytes: i32) -> bool {
    let mut range1 = CircleRange::new(start1, stop1, bytes, step);
    let range2 = CircleRange::new(start2, stop2, bytes, step);
    let mut t1 = CircleRangeTest::from_range(&range1);
    let t2 = CircleRangeTest::from_range(&range2);
    let ok = range1.circle_union(&range2);
    t1.set_union(&t2);
    t1.test_equal(ok, &range1)
}

fn test_pullback_unary(start: u64, stop: u64, step: i32, bytes: i32, opc: OpCode, insize: i32) -> bool {
    let mut range = CircleRange::new(start, stop, bytes, step);
    let mut t = CircleRangeTest::from_range(&range);
    let valid = range.pull_back_unary(opc, insize, bytes);
    t.pullback_unary(opc, insize);
    t.test_equal(valid, &range)
}

fn test_pullback_binary(
    start: u64,
    stop: u64,
    step: i32,
    bytes: i32,
    opc: OpCode,
    slot: usize,
    val: u64,
) -> bool {
    let mut range = CircleRange::new(start, stop, bytes, step);
    let mut t = CircleRangeTest::from_range(&range);
    let valid = range.pull_back_binary(opc, val, slot, bytes, bytes);
    t.pullback_binary(opc, slot as i32, val);
    t.test_equal(valid, &range)
}

fn test_push_unary(start: u64, stop: u64, step: i32, bytes: i32, opc: OpCode, outsize: i32) -> bool {
    let range = CircleRange::new(start, stop, bytes, step);
    let mut res = CircleRange::default();
    let mut t = CircleRangeTest::from_range(&range);
    let valid = res.push_forward_unary(opc, &range, bytes, outsize);
    t.push_unary(opc, outsize);
    t.test_equal(valid, &res)
}

#[allow(clippy::too_many_arguments)]
fn test_push_binary(
    start1: u64,
    stop1: u64,
    step1: i32,
    start2: u64,
    stop2: u64,
    step2: i32,
    bytes: i32,
    opc: OpCode,
    outsize: i32,
) -> bool {
    let range1 = CircleRange::new(start1, stop1, bytes, step1);
    let range2 = CircleRange::new(start2, stop2, bytes, step2);
    let t1 = CircleRangeTest::from_range(&range1);
    let t2 = CircleRangeTest::from_range(&range2);
    let mut res = CircleRange::default();
    let valid = res.push_forward_binary(opc, &range1, &range2, bytes, outsize, 32);
    let mut testres = CircleRangeTest::with_bytes(outsize);
    testres.push_binary(opc, outsize, &t1, &t2);
    testres.test_equal(valid, &res)
}

macro_rules! cr_test {
    ($name:ident, $e:expr) => {
        #[test]
        fn $name() {
            assert!($e);
        }
    };
}

use OpCode::*;

// ---- intersect and union --------------------------------------------------------------------

cr_test!(circlerange_intersect1, test_intersect(1, 20, 10, 30, 1, 4));
cr_test!(circlerange_intersect2, test_intersect(200, 10, 250, 5, 1, 1));
cr_test!(circlerange_intersect3, test_intersect(1, 250, 240, 5, 1, 1));
cr_test!(circlerange_intersect4, test_intersect(4, 100, 248, 52, 4, 1));
cr_test!(
    circlerange_intersect5,
    test_intersect(0x100000, 0x1000fe, 0xfffffffffffffff0, 0xfffffffffffffffe, 2, 8)
);
cr_test!(circlerange_intersect6, test_intersect(0x100, 0x110, 0x110, 0x130, 4, 2));
cr_test!(circlerange_intersect7, test_intersect(0xffe0, 0x20, 0, 0x20, 2, 2));
cr_test!(circlerange_intersect8, test_intersect(0x80, 0x8, 0xd0, 0x80, 1, 1));

cr_test!(circlerange_union1, test_union(1, 20, 10, 30, 1, 4));
cr_test!(circlerange_union2, test_union(200, 10, 250, 5, 1, 1));
cr_test!(circlerange_union3, test_union(1, 250, 240, 5, 1, 1));
cr_test!(circlerange_union4, test_union(4, 100, 248, 52, 4, 1));
cr_test!(
    circlerange_union5,
    test_union(0x100000, 0x1000fe, 0xfffffffffffffff0, 0xfffffffffffffffe, 2, 8)
);
cr_test!(circlerange_union6, test_union(0x100, 0x110, 0x110, 0x130, 4, 2));
cr_test!(circlerange_union7, test_union(0xffe0, 0x20, 0, 0x20, 2, 2));
cr_test!(circlerange_union8, test_union(0x80, 0x8, 0xd0, 0x80, 1, 1));

// ---- pull-back through unary ops --------------------------------------------------------------

cr_test!(circlerange_pullbacknegate1, test_pullback_unary(1, 20, 1, 4, CpuiIntNegate, 4));
cr_test!(circlerange_pullbacknegate2, test_pullback_unary(0xf0, 0x10, 1, 1, CpuiIntNegate, 1));
cr_test!(circlerange_pullbacknegate3, test_pullback_unary(0x10, 0x30, 4, 4, CpuiIntNegate, 4));
cr_test!(circlerange_pullbacknegate4, test_pullback_unary(0xfff0, 0x0, 4, 2, CpuiIntNegate, 2));
cr_test!(circlerange_pullbacknegate5, test_pullback_unary(0xd1, 0x11, 4, 1, CpuiIntNegate, 1));
cr_test!(circlerange_pullbacknegate6, test_pullback_unary(0, 0x30, 4, 1, CpuiIntNegate, 1));

cr_test!(circlerange_pullbackminus1, test_pullback_unary(1, 20, 1, 4, CpuiInt2comp, 4));
cr_test!(circlerange_pullbackminus2, test_pullback_unary(0xf0, 0x10, 1, 1, CpuiInt2comp, 1));
cr_test!(circlerange_pullbackminus3, test_pullback_unary(0x10, 0x30, 4, 4, CpuiInt2comp, 4));
cr_test!(circlerange_pullbackminus4, test_pullback_unary(0xfff0, 0x0, 4, 2, CpuiInt2comp, 2));
cr_test!(circlerange_pullbackminus5, test_pullback_unary(0xd1, 0x11, 4, 1, CpuiInt2comp, 1));
cr_test!(circlerange_pullbackminus6, test_pullback_unary(0, 0x30, 4, 1, CpuiInt2comp, 1));

cr_test!(circlerange_pullbackzext1, test_pullback_unary(1, 20, 1, 4, CpuiIntZext, 2));
cr_test!(circlerange_pullbackzext2, test_pullback_unary(0xfff0, 0xff10, 1, 2, CpuiIntZext, 1));
cr_test!(circlerange_pullbackzext3, test_pullback_unary(0x10, 0x30, 4, 4, CpuiIntZext, 1));
cr_test!(circlerange_pullbackzext4, test_pullback_unary(0xfff0, 0x0, 4, 2, CpuiIntZext, 1));
cr_test!(circlerange_pullbackzext5, test_pullback_unary(0xffd1, 0x11, 4, 2, CpuiIntZext, 1));
cr_test!(circlerange_pullbackzext6, test_pullback_unary(0, 0x30, 4, 4, CpuiIntZext, 2));

cr_test!(circlerange_pullbacksext1, test_pullback_unary(1, 20, 1, 4, CpuiIntSext, 2));
cr_test!(circlerange_pullbacksext2, test_pullback_unary(0xfff0, 0x10, 1, 2, CpuiIntSext, 1));
cr_test!(circlerange_pullbacksext3, test_pullback_unary(0x10, 0x30, 4, 4, CpuiIntSext, 2));
cr_test!(circlerange_pullbacksext4, test_pullback_unary(0xfff0, 0x0, 4, 2, CpuiIntSext, 1));
cr_test!(circlerange_pullbacksext5, test_pullback_unary(0xffd1, 0x11, 4, 2, CpuiIntSext, 1));
cr_test!(circlerange_pullbacksext6, test_pullback_unary(0, 0x30, 4, 2, CpuiIntSext, 1));

// ---- pull-back through binary ops -------------------------------------------------------------

cr_test!(circlerange_pullbackadd1, test_pullback_binary(1, 20, 1, 4, CpuiIntAdd, 0, 0xfffffffd));
cr_test!(circlerange_pullbackadd2, test_pullback_binary(0xf0, 0x10, 1, 1, CpuiIntAdd, 0, 0xfffffffd));
cr_test!(circlerange_pullbackadd3, test_pullback_binary(0x10, 0x30, 4, 4, CpuiIntAdd, 0, 0xfffffffd));
cr_test!(circlerange_pullbackadd4, test_pullback_binary(0xfff0, 0x0, 4, 2, CpuiIntAdd, 0, 0xfffffffd));
cr_test!(circlerange_pullbackadd5, test_pullback_binary(0xd1, 0x11, 4, 1, CpuiIntAdd, 0, 0xfffffffd));
cr_test!(circlerange_pullbackadd6, test_pullback_binary(0, 0x30, 4, 1, CpuiIntAdd, 0, 0xfffffffd));

cr_test!(circlerange_pullbacksub1, test_pullback_binary(1, 20, 1, 4, CpuiIntSub, 0, 0xfffffffd));
cr_test!(circlerange_pullbacksub2, test_pullback_binary(0xf0, 0x10, 1, 1, CpuiIntSub, 0, 0xfffffffd));
cr_test!(circlerange_pullbacksub3, test_pullback_binary(0x10, 0x30, 4, 4, CpuiIntSub, 0, 0xfffffffd));
cr_test!(circlerange_pullbacksub4, test_pullback_binary(0xfff0, 0x0, 4, 2, CpuiIntSub, 0, 0xfffffffd));
cr_test!(circlerange_pullbacksub5, test_pullback_binary(0xd1, 0x11, 4, 1, CpuiIntSub, 0, 0xfffffffd));
cr_test!(circlerange_pullbacksub6, test_pullback_binary(0, 0x30, 4, 1, CpuiIntSub, 0, 0xfffffffd));

#[test]
fn circlerange_pullbackright1() {
    let mut range = CircleRange::new(0x01, 0x0f, 2, 1);
    assert!(range.pull_back_binary(CpuiIntRight, 8, 0, 2, 2));
    assert_eq!(range.get_min(), 0x100);
    assert_eq!(range.get_end(), 0xf00);
}

#[test]
fn circlerange_pullbackright2() {
    let mut range = CircleRange::new(0xf0, 0x10, 2, 1);
    assert!(range.pull_back_binary(CpuiIntRight, 8, 0, 2, 2));
    assert_eq!(range.get_min(), 0xf000);
    assert_eq!(range.get_end(), 0x1000);
}

#[test]
fn circlerange_pullbackright3() {
    let mut range = CircleRange::new(0xf0, 0x10, 1, 1);
    assert!(range.pull_back_binary(CpuiIntRight, 1, 0, 1, 1));
    assert_eq!(range.get_min(), 0);
    assert_eq!(range.get_end(), 0x20);
}

#[test]
fn circlerange_pullbackright4() {
    let mut range = CircleRange::new(0x01, 0x0f, 2, 2);
    assert!(!range.pull_back_binary(CpuiIntRight, 8, 0, 2, 2));
}

#[test]
fn circlerange_pullbacksright1() {
    let mut range = CircleRange::new(0x01, 0x0f, 2, 1);
    assert!(range.pull_back_binary(CpuiIntSright, 8, 0, 2, 2));
    assert_eq!(range.get_min(), 0x100);
    assert_eq!(range.get_end(), 0xf00);
}

#[test]
fn circlerange_pullbacksright2() {
    let mut range = CircleRange::new(0xf0, 0x10, 1, 1);
    assert!(range.pull_back_binary(CpuiIntSright, 2, 0, 1, 1));
    assert_eq!(range.get_min(), 0xc0);
    assert_eq!(range.get_end(), 0x40);
}

#[test]
fn circlerange_pullbacksright3() {
    let mut range = CircleRange::new(0x10, 0x30, 1, 1);
    assert!(range.pull_back_binary(CpuiIntSright, 2, 0, 1, 1));
    assert_eq!(range.get_min(), 0x40);
    assert_eq!(range.get_end(), 0x80);
}

#[test]
fn circlerange_pullbacksright4() {
    let mut range = CircleRange::new(0x01, 0x0f, 2, 2);
    assert!(!range.pull_back_binary(CpuiIntSright, 8, 0, 2, 2));
}

/// One pull-back of a boolean range through a comparison: check the resulting `[min, end)`.
fn check_bool_pullback(b: bool, opc: OpCode, val: u64, in_size: i32, min: u64, end: u64) {
    let mut range = CircleRange::from_bool(b);
    assert!(range.pull_back_binary(opc, val, 0, in_size, 1));
    assert_eq!(range.get_min(), min);
    assert_eq!(range.get_end(), end);
}

#[test]
fn circlerange_pullbackequal1() {
    check_bool_pullback(true, CpuiIntEqual, 0x1234, 4, 0x1234, 0x1235);
}
#[test]
fn circlerange_pullbackequal2() {
    check_bool_pullback(false, CpuiIntEqual, 0x1234, 2, 0x1235, 0x1234);
}
#[test]
fn circlerange_pullbacknotequal1() {
    check_bool_pullback(false, CpuiIntNotequal, 0x1234, 4, 0x1234, 0x1235);
}
#[test]
fn circlerange_pullbacknotequal2() {
    check_bool_pullback(true, CpuiIntNotequal, 0x1234, 2, 0x1235, 0x1234);
}
#[test]
fn circlerange_pullbackcarry1() {
    check_bool_pullback(true, CpuiIntCarry, 0x1234, 2, 0xedcc, 0);
}
#[test]
fn circlerange_pullbackcarry2() {
    check_bool_pullback(false, CpuiIntCarry, 0x1234, 2, 0, 0xedcc);
}
#[test]
fn circlerange_pullbackless1() {
    check_bool_pullback(false, CpuiIntLess, 0x1234, 4, 0x1234, 0);
}
#[test]
fn circlerange_pullbackless2() {
    check_bool_pullback(true, CpuiIntLess, 0x1234, 2, 0, 0x1234);
}
#[test]
fn circlerange_pullbacklessequal1() {
    check_bool_pullback(false, CpuiIntLessequal, 0x1234, 4, 0x1235, 0);
}
#[test]
fn circlerange_pullbacklessequal2() {
    check_bool_pullback(true, CpuiIntLessequal, 0x1234, 2, 0, 0x1235);
}
#[test]
fn circlerange_pullbacksless1() {
    check_bool_pullback(false, CpuiIntSless, 0x1234, 4, 0x1234, 0x80000000);
}
#[test]
fn circlerange_pullbacksless2() {
    check_bool_pullback(true, CpuiIntSless, 0x1234, 2, 0x8000, 0x1234);
}
#[test]
fn circlerange_pullbackslessequal1() {
    check_bool_pullback(false, CpuiIntSlessequal, 0x1234, 4, 0x1235, 0x80000000);
}
#[test]
fn circlerange_pullbackslessequal2() {
    check_bool_pullback(true, CpuiIntSlessequal, 0x1234, 2, 0x8000, 0x1235);
}

// ---- push-forward through unary ops ------------------------------------------------------------

cr_test!(circlerange_pushnegate1, test_push_unary(1, 20, 1, 4, CpuiIntNegate, 4));
cr_test!(circlerange_pushnegate2, test_push_unary(0xf0, 0x10, 1, 1, CpuiIntNegate, 1));
cr_test!(circlerange_pushnegate3, test_push_unary(0x10, 0x30, 4, 4, CpuiIntNegate, 4));
cr_test!(circlerange_pushnegate4, test_push_unary(0xfff0, 0x0, 4, 2, CpuiIntNegate, 2));
cr_test!(circlerange_pushnegate5, test_push_unary(0xd1, 0x11, 4, 1, CpuiIntNegate, 1));
cr_test!(circlerange_pushnegate6, test_push_unary(0, 0x30, 4, 1, CpuiIntNegate, 1));

cr_test!(circlerange_pushminus1, test_push_unary(1, 20, 1, 4, CpuiInt2comp, 4));
cr_test!(circlerange_pushminus2, test_push_unary(0xf0, 0x10, 1, 1, CpuiInt2comp, 1));
cr_test!(circlerange_pushminus3, test_push_unary(0x10, 0x30, 4, 4, CpuiInt2comp, 4));
cr_test!(circlerange_pushminus4, test_push_unary(0xfff0, 0x0, 4, 2, CpuiInt2comp, 2));
cr_test!(circlerange_pushminus5, test_push_unary(0xd1, 0x11, 4, 1, CpuiInt2comp, 1));
cr_test!(circlerange_pushminus6, test_push_unary(0, 0x30, 4, 1, CpuiInt2comp, 1));

cr_test!(circlerange_pushzext1, test_push_unary(1, 20, 1, 2, CpuiIntZext, 4));
cr_test!(circlerange_pushzext2, test_push_unary(0xfff0, 0xff10, 1, 2, CpuiIntZext, 4));
cr_test!(circlerange_pushzext3, test_push_unary(0x10, 0x30, 4, 2, CpuiIntZext, 4));
cr_test!(circlerange_pushzext4, test_push_unary(0xfff0, 0x0, 4, 2, CpuiIntZext, 4));
cr_test!(circlerange_pushzext5, test_push_unary(0xffd1, 0xfff1, 4, 2, CpuiIntZext, 4));
cr_test!(circlerange_pushzext6, test_push_unary(0, 0x30, 4, 1, CpuiIntZext, 2));
cr_test!(circlerange_pushzext7, test_push_unary(0, 0, 4, 1, CpuiIntZext, 2));

cr_test!(circlerange_pushsext1, test_push_unary(1, 20, 1, 2, CpuiIntSext, 4));
cr_test!(circlerange_pushsext2, test_push_unary(0xfff0, 0xff10, 1, 2, CpuiIntSext, 4));
cr_test!(circlerange_pushsext3, test_push_unary(0x10, 0x30, 4, 2, CpuiIntSext, 4));
cr_test!(circlerange_pushsext4, test_push_unary(0xfff0, 0x0, 4, 2, CpuiIntSext, 4));
cr_test!(circlerange_pushsext5, test_push_unary(0xffd1, 0xfff1, 4, 2, CpuiIntSext, 4));
cr_test!(circlerange_pushsext6, test_push_unary(0, 0x30, 4, 1, CpuiIntSext, 2));
cr_test!(circlerange_pushsext7, test_push_unary(0, 0, 4, 1, CpuiIntSext, 2));

// ---- push-forward through binary ops -----------------------------------------------------------

cr_test!(circlerange_pushadd1, test_push_binary(10, 15, 1, 30, 35, 1, 1, CpuiIntAdd, 1));
cr_test!(circlerange_pushadd2, test_push_binary(1, 10, 1, 0xfffffffe, 5, 1, 4, CpuiIntAdd, 4));
cr_test!(circlerange_pushadd3, test_push_binary(0, 20, 4, 0xfff0, 6, 2, 2, CpuiIntAdd, 2));
cr_test!(circlerange_pushadd4, test_push_binary(1, 250, 1, 20, 30, 1, 1, CpuiIntAdd, 1));

cr_test!(circlerange_pushmult1, test_push_binary(0x1000, 0x1010, 1, 2, 3, 1, 4, CpuiIntMult, 4));
cr_test!(circlerange_pushmult2, test_push_binary(0xfffc, 8, 2, 4, 5, 1, 2, CpuiIntMult, 2));
cr_test!(circlerange_pushmult3, test_push_binary(5, 133, 1, 2, 3, 1, 1, CpuiIntMult, 1));

cr_test!(circlerange_pushleft1, test_push_binary(1, 5, 1, 1, 2, 1, 4, CpuiIntLeft, 4));
cr_test!(circlerange_pushleft2, test_push_binary(8, 72, 4, 2, 3, 1, 1, CpuiIntLeft, 1));

cr_test!(circlerange_pushsubpiece1, test_push_binary(0xfffe, 0x10005, 1, 0, 1, 1, 4, CpuiSubpiece, 1));
cr_test!(circlerange_pushsubpiece2, test_push_binary(0xfffe, 0x10005, 1, 1, 2, 1, 4, CpuiSubpiece, 1));
cr_test!(circlerange_pushsubpiece3, test_push_binary(0x10f0, 0x1200, 1, 0, 1, 1, 4, CpuiSubpiece, 1));

cr_test!(circlerange_pushright1, test_push_binary(0x30a6, 0x30c0, 2, 4, 5, 1, 2, CpuiIntRight, 2));
cr_test!(circlerange_pushright2, test_push_binary(0xfe00, 0xffc0, 0x20, 9, 10, 1, 2, CpuiIntRight, 2));
cr_test!(circlerange_pushright3, test_push_binary(7, 10, 1, 4, 5, 1, 4, CpuiIntRight, 4));

cr_test!(circlerange_pushsright1, test_push_binary(0x3000, 0x3064, 4, 3, 4, 1, 2, CpuiIntSright, 2));
cr_test!(circlerange_pushsright2, test_push_binary(0xfff0, 0x24, 4, 3, 4, 1, 2, CpuiIntSright, 2));

// ---- the rest of the class (not in testcirclerange.cc) -----------------------------------------

#[test]
fn constructors_and_predicates() {
    let e = CircleRange::default();
    assert!(e.is_empty() && !e.is_full() && !e.is_single());
    assert_eq!(e.get_size(), 0);

    let mut full = CircleRange::empty();
    full.set_full(2);
    assert!(full.is_full() && !full.is_empty() && !full.is_single());
    assert_eq!(full.get_mask(), 0xffff);
    assert_eq!(full.get_size(), 0x10000);

    let single = CircleRange::single(0x7f, 1);
    assert!(single.is_single());
    assert_eq!((single.get_min(), single.get_max(), single.get_end()), (0x7f, 0x7f, 0x80));
    let wrap = CircleRange::single(0xff, 1);
    assert_eq!(wrap.get_end(), 0);

    let b = CircleRange::from_bool(true);
    assert_eq!((b.get_min(), b.get_end(), b.get_mask()), (1, 2, 0xff));
    assert_eq!(CircleRange::from_bool(false).get_end(), 1);

    let mut r = CircleRange::default();
    r.set_range(4, 20, 1, 4);
    assert_eq!(r.get_size(), 4);
    assert_eq!(r.get_max(), 16);
    assert_eq!(r.get_step(), 4);
    r.set_single(9, 4);
    assert!(r.is_single());
}

#[test]
fn size_of_wrapping_and_full_ranges() {
    assert_eq!(CircleRange::new(0xf0, 0x10, 1, 1).get_size(), 0x20);
    assert_eq!(CircleRange::new(0, 0, 1, 1).get_size(), 0x100);
    // Full 8-byte range: the documented off-by-one lie
    let mut f = CircleRange::default();
    f.set_full(8);
    assert_eq!(f.get_size(), u64::MAX);
    // With a step the lie is divided
    assert_eq!(CircleRange::new(0, 0, 8, 4).get_size(), u64::MAX / 4 + 1);
}

#[test]
fn equality_ignores_empty_payload() {
    let mut a = CircleRange::new(1, 5, 1, 1);
    let mut b = CircleRange::new(7, 9, 2, 2);
    assert_ne!(a, b);
    assert!(a.intersect(&CircleRange::new(10, 20, 1, 1)));
    assert!(a.is_empty());
    assert!(b.intersect(&CircleRange::new(0x100, 0x200, 2, 2)));
    assert!(b.is_empty());
    assert_eq!(a, b);
    assert_eq!(CircleRange::default(), a);
}

#[test]
fn contains_range_and_value() {
    let big = CircleRange::new(0, 100, 1, 1);
    assert!(big.contains(&CircleRange::new(10, 20, 1, 1)));
    assert!(big.contains(&CircleRange::new(0, 100, 1, 1)));
    assert!(!big.contains(&CircleRange::new(10, 120, 1, 1)));
    assert!(big.contains(&CircleRange::default()));
    assert!(!CircleRange::default().contains(&big));
    assert!(CircleRange::default().contains(&CircleRange::default()));
    let mut full = CircleRange::default();
    full.set_full(1);
    assert!(full.contains(&big));
    assert!(!big.contains(&full));
    // A larger step cannot hold a smaller one, but can hold a single value
    let stride = CircleRange::new(0, 64, 1, 4);
    assert!(!stride.contains(&big));
    assert!(big.contains(&stride));
    assert!(stride.contains(&CircleRange::single(8, 1)));
    assert!(!stride.contains(&CircleRange::single(9, 1)));
    // Wrapping
    let wrap = CircleRange::new(0xf0, 0x10, 1, 1);
    assert!(wrap.contains_val(0xff) && wrap.contains_val(0) && wrap.contains_val(0xf));
    assert!(!wrap.contains_val(0x10) && !wrap.contains_val(0xef));
    assert!(stride.contains_val(12) && !stride.contains_val(13) && !stride.contains_val(64));
    assert!(!CircleRange::default().contains_val(0));
}

#[test]
fn iteration_visits_each_element() {
    let r = CircleRange::new(0xfc, 0x8, 1, 4);
    let mut val = r.get_min();
    let mut seen = vec![val];
    while r.get_next(&mut val) {
        seen.push(val);
    }
    assert_eq!(seen, vec![0xfc, 0x00, 0x04]);
}

#[test]
fn max_info() {
    assert_eq!(CircleRange::new(1, 20, 4, 1).get_max_info(), 5);
    // Contains the half point: full information
    assert_eq!(CircleRange::new(0, 0x100, 1, 1).get_max_info(), 8);
    let mut f = CircleRange::default();
    f.set_full(4);
    assert_eq!(f.get_max_info(), 32);
}

#[test]
fn set_nz_mask_cases() {
    let mut r = CircleRange::default();
    assert!(r.set_nz_mask(0xff, 4));
    assert_eq!((r.get_min(), r.get_end(), r.get_step(), r.get_mask()), (0, 0x100, 1, 0xffff_ffff));
    assert!(r.set_nz_mask(0xf0, 4)); // step 16
    assert_eq!((r.get_min(), r.get_end(), r.get_step()), (0, 0x100, 16));
    assert!(r.set_nz_mask(0, 2)); // all zero: just 0
    assert!(r.is_single() && r.get_min() == 0);
    assert!(r.set_nz_mask(0xffff, 2)); // all ones: everything
    assert!(r.is_full());
    let before = r;
    assert!(!r.set_nz_mask(0b1011, 4)); // two sections of ones
    assert_eq!(r, before);
    assert!(!r.set_nz_mask(0b1010_0101, 4)); // too many transitions
}

#[test]
fn set_stride_changes_phase() {
    let mut r = CircleRange::new(1, 20, 1, 1);
    r.set_stride(4, 1); // 1,5,9,13,17
    assert_eq!((r.get_min(), r.get_end(), r.get_step()), (1, 21, 4));
    assert!(!r.is_empty());
    let mut s = CircleRange::new(0, 4, 1, 1);
    s.set_stride(4, 0);
    assert!(s.is_single() && s.get_min() == 0);
    let mut same = CircleRange::new(0, 8, 1, 4);
    same.set_stride(4, 3);
    assert_eq!(same.get_min(), 0); // unchanged: the step did not change
}

#[test]
fn invert_and_translate() {
    let mut r = CircleRange::new(5, 10, 1, 1);
    assert_eq!(r.invert(), 1);
    assert_eq!((r.get_min(), r.get_end()), (10, 5));
    let mut s = CircleRange::new(0, 64, 1, 4);
    assert_eq!(s.invert(), 4);
    assert_eq!(s.get_step(), 1);
    let mut e = CircleRange::default();
    e.invert();
    assert!(e.is_full());
    let mut f = CircleRange::default();
    f.set_full(1);
    f.invert();
    assert!(f.is_empty());

    use RangeComparison::*;
    let eq = CircleRange::single(7, 1).translate_to_op();
    assert_eq!(eq, Op { opcode: CpuiIntEqual, constant: 7, slot: 0 });
    let ne = CircleRange::new(8, 7, 1, 1).translate_to_op();
    assert_eq!(ne, Op { opcode: CpuiIntNotequal, constant: 7, slot: 0 });
    assert_eq!(
        CircleRange::new(0, 10, 1, 1).translate_to_op(),
        Op { opcode: CpuiIntLess, constant: 10, slot: 1 }
    );
    assert_eq!(
        CircleRange::new(10, 0, 1, 1).translate_to_op(),
        Op { opcode: CpuiIntLess, constant: 9, slot: 0 }
    );
    assert_eq!(
        CircleRange::new(0x80, 0x20, 1, 1).translate_to_op(),
        Op { opcode: CpuiIntSless, constant: 0x20, slot: 1 }
    );
    assert_eq!(
        CircleRange::new(0x20, 0x80, 1, 1).translate_to_op(),
        Op { opcode: CpuiIntSless, constant: 0x1f, slot: 0 }
    );
    assert_eq!(CircleRange::new(0x20, 0x40, 1, 1).translate_to_op(), Impossible);
    assert_eq!(CircleRange::new(0, 64, 1, 4).translate_to_op(), Impossible);
    assert_eq!(CircleRange::new(3, 3, 1, 1).translate_to_op(), All);
    assert_eq!(CircleRange::default().translate_to_op(), RangeComparison::None);
}

#[test]
fn minimal_container_cases() {
    // Two singles a power of two apart get a step
    let mut a = CircleRange::single(4, 1);
    assert!(!a.minimal_container(&CircleRange::single(12, 1), 32));
    assert_eq!(a.get_step(), 8);
    assert_eq!((a.get_min(), a.get_end()), (4, 20));
    // Not a power of two: plain minimal range
    let mut b = CircleRange::single(4, 1);
    assert!(!b.minimal_container(&CircleRange::single(10, 1), 32));
    assert_eq!((b.get_min(), b.get_end(), b.get_step()), (4, 11, 1));
    // Beyond maxStep
    let mut c = CircleRange::single(0, 1);
    assert!(!c.minimal_container(&CircleRange::single(64, 1), 32));
    assert_eq!((c.get_min(), c.get_end(), c.get_step()), (0, 65, 1));
    // Disjoint ranges: choose the smaller gap, wrapping
    let mut d = CircleRange::new(0xf0, 0xf8, 1, 1);
    d.minimal_container(&CircleRange::new(2, 4, 1, 1), 32);
    assert_eq!((d.get_min(), d.get_end()), (0xf0, 4));
    // Overlapping ranges
    let mut e = CircleRange::new(0, 10, 1, 1);
    e.minimal_container(&CircleRange::new(5, 20, 1, 1), 32);
    assert_eq!((e.get_min(), e.get_end()), (0, 20));
    // Covering the whole circle
    let mut f = CircleRange::new(0, 0x90, 1, 1);
    assert!(f.minimal_container(&CircleRange::new(0x80, 0x10, 1, 1), 32));
    assert!(f.is_full());
}

#[test]
fn union_with_different_steps_and_domains() {
    // A single value joins a stride range of the same phase
    let mut r = CircleRange::new(0, 16, 1, 4);
    assert!(r.circle_union(&CircleRange::single(16, 1)));
    assert_eq!((r.get_min(), r.get_end(), r.get_step()), (0, 20, 4));
    // Different phase: two pieces
    let mut s = CircleRange::new(0, 16, 1, 4);
    let before = s;
    assert!(!s.circle_union(&CircleRange::single(17, 1)));
    assert_eq!(s, before);
    // Different domains
    let mut t = CircleRange::new(0, 4, 1, 1);
    assert!(!t.circle_union(&CircleRange::new(0, 4, 2, 1)));
    // Disjoint: two pieces
    let mut u = CircleRange::new(0, 4, 1, 1);
    assert!(!u.circle_union(&CircleRange::new(10, 14, 1, 1)));
    // Union with empty
    let mut v = CircleRange::default();
    assert!(v.circle_union(&CircleRange::new(1, 3, 1, 1)));
    assert_eq!(v.get_min(), 1);
    assert!(v.circle_union(&CircleRange::default()));
    assert_eq!(v.get_min(), 1);
}

#[test]
fn intersect_with_different_domains_and_two_pieces() {
    // Intersecting with a smaller domain truncates
    let mut r = CircleRange::new(0x10, 0x200, 2, 1);
    assert!(r.intersect(&CircleRange::new(0, 0x80, 1, 1)));
    assert_eq!((r.get_min(), r.get_end(), r.get_mask()), (0x10, 0x80, 0xff));
    // Two ranges overlapping at both ends give two pieces
    let mut a = CircleRange::new(0xc0, 0x40, 1, 1);
    let before = a;
    assert!(!a.intersect(&CircleRange::new(0x20, 0xe0, 1, 1)));
    assert_eq!(a, before);
    // Intersecting with a full range leaves the other
    let mut full = CircleRange::default();
    full.set_full(1);
    assert!(full.intersect(&CircleRange::new(3, 9, 1, 1)));
    assert_eq!((full.get_min(), full.get_end()), (3, 9));
    // A step-1 range intersected with a stride range takes the stride and phase
    let mut p = CircleRange::new(0, 16, 1, 1);
    assert!(p.intersect(&CircleRange::new(1, 17, 1, 4)));
    assert_eq!((p.get_min(), p.get_end(), p.get_step()), (1, 17, 4));
    let mut q = CircleRange::new(0, 16, 1, 4);
    assert!(q.intersect(&CircleRange::new(1, 17, 1, 1)));
    assert_eq!((q.get_min(), q.get_end(), q.get_step()), (4, 16, 4));
}

#[test]
fn widen_matches_a_bound() {
    let mut r = CircleRange::new(0, 5, 1, 1);
    r.widen(&CircleRange::new(0, 100, 1, 1), true); // left stable: take the right bound
    assert_eq!((r.get_min(), r.get_end()), (0, 100));
    let mut s = CircleRange::new(50, 100, 1, 1);
    s.widen(&CircleRange::new(10, 100, 1, 1), false); // right stable: take the left bound
    assert_eq!((s.get_min(), s.get_end()), (10, 100));
    let mut t = CircleRange::new(0, 5, 1, 1);
    t.widen(&CircleRange::new(0, 0x100, 1, 1), true); // reaches the whole domain: normalized
    assert!(t.is_full());
}

#[test]
fn pull_back_unary_misc() {
    let mut empty = CircleRange::default();
    assert!(empty.pull_back_unary(CpuiIntNegate, 4, 4));
    assert!(empty.is_empty());
    // BOOL_NEGATE flips a boolean
    let mut b = CircleRange::from_bool(true);
    assert!(b.pull_back_unary(CpuiBoolNegate, 1, 1));
    assert_eq!((b.get_min(), b.get_end()), (0, 1));
    // COPY is identity
    let mut c = CircleRange::new(3, 9, 4, 1);
    assert!(c.pull_back_unary(CpuiCopy, 4, 4));
    assert_eq!((c.get_min(), c.get_end()), (3, 9));
    // An op with no pull-back
    assert!(!c.pull_back_unary(CpuiIntMult, 4, 4));
}

#[test]
fn push_forward_misc() {
    let mut out = CircleRange::default();
    // Empty input gives empty output
    assert!(out.push_forward_unary(CpuiCopy, &CircleRange::default(), 4, 4));
    assert!(out.is_empty());
    // CAST/COPY pass through
    let r = CircleRange::new(5, 9, 4, 1);
    assert!(out.push_forward_unary(CpuiCast, &r, 4, 4));
    assert_eq!(out, r);
    // Booleans
    assert!(out.push_forward_unary(CpuiBoolNegate, &CircleRange::from_bool(true), 1, 1));
    assert_eq!((out.get_min(), out.get_end(), out.get_mask()), (0, 2, 0xff));
    // Comparison output is a boolean
    assert!(out.push_forward_binary(CpuiIntLess, &r, &r, 4, 1, 32));
    assert_eq!((out.get_min(), out.get_end()), (0, 2));
    // An unsupported op
    assert!(!out.push_forward_unary(CpuiIntMult, &r, 4, 4));
    assert!(!out.push_forward_binary(CpuiIntDiv, &r, &r, 4, 4, 32));
    // Ptradd: base + index * size
    let base = CircleRange::single(0x1000, 8);
    let index = CircleRange::new(0, 4, 8, 1);
    let size = CircleRange::single(8, 8);
    assert!(out.push_forward_trinary(CpuiPtradd, &base, &index, &size, 8, 8, 32));
    assert_eq!((out.get_min(), out.get_end(), out.get_step()), (0x1000, 0x1020, 8));
    assert!(!out.push_forward_trinary(CpuiIntAdd, &base, &index, &size, 8, 8, 32));
}

#[test]
fn display_matches_print_raw() {
    assert_eq!(CircleRange::default().to_string(), "(empty)");
    assert_eq!(CircleRange::single(0x1f, 1).to_string(), "[1f]");
    assert_eq!(CircleRange::new(0x10, 0x20, 1, 1).to_string(), "[10,20)");
    assert_eq!(CircleRange::new(0x10, 0x20, 1, 4).to_string(), "[10,20,4)");
    let mut f = CircleRange::default();
    f.set_full(2);
    assert_eq!(f.to_string(), "(full)");
    assert_eq!(CircleRange::new(0, 0, 2, 2).to_string(), "(full,2)");
}

#[test]
fn explicit_boundaries_are_reduced_to_the_domain() {
    // 12.2 masks the boundaries given to the constructor and to `setRange`
    let r = CircleRange::new(0x1_0000_0010, 0x2_0000_0020, 4, 1);
    assert_eq!((r.get_min(), r.get_end(), r.get_mask()), (0x10, 0x20, 0xffff_ffff));
    let mut s = CircleRange::default();
    s.set_range(0xffff_ff00, 0x1_0000_0100, 2, 1);
    assert_eq!((s.get_min(), s.get_end(), s.get_mask()), (0xff00, 0x100, 0xffff));
    assert!(s.contains_val(0xff80));
}
