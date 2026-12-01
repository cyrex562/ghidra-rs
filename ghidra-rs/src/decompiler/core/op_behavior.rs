//! P-code operation semantics (`opbehavior.hh` / `opbehavior.cc`).
//!
//! C++ has one `OpBehavior` subclass per opcode, each overriding up to three virtual
//! `evaluate*` methods and two `recoverInput*` methods. The set is closed and keyed by
//! [`OpCode`], so here it is one [`OpBehavior`] struct (opcode plus the flags the base class
//! stores) whose methods `match` on the opcode. See `docs/decompiler-shapes.md` for the decision.
//!
//! All values are `uintb` ([`u64`]); sizes are `int4` ([`i32`]) byte counts. Shift counts that
//! are not smaller than the word size follow the C++ expressions on `x86` (the shift count is
//! reduced modulo 64) wherever the C++ itself does not test for them first.
//!
//! # Differences from C++
//!
//! * A zero denominator after sign extension (`INT_SDIV`/`INT_SREM` with an in-size-zero but
//!   out-of-size-nonzero divisor) is an [`EvaluationError`]; C++ takes a hardware fault.
//!   `i64::MIN / -1` wraps instead of faulting.
//! * Float operations with no format for the operand size fall back to the base-class
//!   "unimplemented" error, exactly as in C++.

use std::sync::Arc;

use thiserror::Error;

use super::address::{
    calc_mask, count_leading_zeros, popcount, sign_extend, sign_extend_sized, signbit_negative,
    uintb_negate, zero_extend,
};
use super::error::CoreError;
use super::float_format::{FloatFormat, FloatFormatSet};
use crate::decompiler::opcodes::op_code::OpCode;

/// Failure raised while evaluating an operation on constants (`EvaluationError`, a
/// `LowlevelError` subclass in C++). Also used for the base-class "unimplemented" errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct EvaluationError(pub String);

impl EvaluationError {
    fn new(msg: impl Into<String>) -> Self {
        EvaluationError(msg.into())
    }
}

impl From<EvaluationError> for CoreError {
    fn from(e: EvaluationError) -> Self {
        CoreError::LowLevel(e.0)
    }
}

/// Result of evaluating or inverting an operation.
pub type EvalResult = Result<u64, EvaluationError>;

#[inline]
fn shl(v: u64, sa: i64) -> u64 {
    v.wrapping_shl(sa as u32)
}

#[inline]
fn shr(v: u64, sa: i64) -> u64 {
    v.wrapping_shr(sa as u32)
}

/// The behavior of one p-code operation: how its output is computed from constant inputs, and
/// (for some operations) how an input is recovered from the output (`OpBehavior` and its
/// subclasses).
///
/// Cloning is cheap; the float operations share the float format table by `Arc`.
#[derive(Clone, Debug)]
pub struct OpBehavior {
    opcode: OpCode,
    is_unary: bool,
    is_special: bool,
    /// `true` for an instance of the C++ base class itself (a "dummy" behavior): nothing can
    /// be evaluated, only the flags are meaningful.
    base_only: bool,
    /// The float formats consulted by the `FLOAT_*` operations (C++ keeps the `Translate`).
    floats: Option<Arc<FloatFormatSet>>,
}

impl OpBehavior {
    /// A plain base-class behavior with the flags given (`OpBehavior(opc,isun)`,
    /// `OpBehavior(opc,isun,isspec)`): it evaluates nothing.
    pub fn base(opcode: OpCode, is_unary: bool, is_special: bool) -> OpBehavior {
        OpBehavior { opcode, is_unary, is_special, base_only: true, floats: None }
    }

    /// The behavior class C++ defines for `opcode`, or `None` for opcodes that have none
    /// (`CPUI_UNUSED1`, `CPUI_MAX`, the blank opcode). `floats` supplies the float formats for
    /// the `FLOAT_*` operations.
    ///
    /// For `PTRADD` and `PTRSUB` this is the real `OpBehaviorPtradd`/`OpBehaviorPtrsub` that
    /// `TypeOpPtradd`/`TypeOpPtrsub` own; [`OpBehavior::register_instructions`] instead
    /// registers the base class for those two, as `OpBehavior::registerInstructions` does.
    pub fn for_opcode(opcode: OpCode, floats: Option<Arc<FloatFormatSet>>) -> Option<OpBehavior> {
        use OpCode::*;
        let (is_unary, is_special, uses_floats) = match opcode {
            CpuiCopy | CpuiIntZext | CpuiIntSext | CpuiInt2comp | CpuiIntNegate
            | CpuiBoolNegate | CpuiPopcount | CpuiLzcount => (true, false, false),
            CpuiFloatNan | CpuiFloatNeg | CpuiFloatAbs | CpuiFloatSqrt | CpuiFloatInt2float
            | CpuiFloatFloat2float | CpuiFloatTrunc | CpuiFloatCeil | CpuiFloatFloor
            | CpuiFloatRound => (true, false, true),
            CpuiFloatEqual | CpuiFloatNotequal | CpuiFloatLess | CpuiFloatLessequal
            | CpuiFloatAdd | CpuiFloatDiv | CpuiFloatMult | CpuiFloatSub => (false, false, true),
            CpuiIntEqual | CpuiIntNotequal | CpuiIntSless | CpuiIntSlessequal | CpuiIntLess
            | CpuiIntLessequal | CpuiIntAdd | CpuiIntSub | CpuiIntCarry | CpuiIntScarry
            | CpuiIntSborrow | CpuiIntXor | CpuiIntAnd | CpuiIntOr | CpuiIntLeft
            | CpuiIntRight | CpuiIntSright | CpuiIntMult | CpuiIntDiv | CpuiIntSdiv
            | CpuiIntRem | CpuiIntSrem | CpuiBoolXor | CpuiBoolAnd | CpuiBoolOr | CpuiPiece
            | CpuiSubpiece | CpuiPtradd | CpuiPtrsub => (false, false, false),
            CpuiLoad | CpuiStore | CpuiBranch | CpuiCbranch | CpuiBranchind | CpuiCall
            | CpuiCallind | CpuiCallother | CpuiReturn | CpuiMultiequal | CpuiIndirect
            | CpuiCast | CpuiSegmentop | CpuiCpoolref | CpuiNew => {
                return Some(OpBehavior::base(opcode, false, true))
            }
            CpuiInsert | CpuiZpull | CpuiSpull => {
                return Some(OpBehavior::base(opcode, false, false))
            }
            _ => return None,
        };
        Some(OpBehavior {
            opcode,
            is_unary,
            is_special,
            base_only: false,
            floats: if uses_floats { floats } else { None },
        })
    }

    /// Build all p-code behaviors, indexed by [`OpCode::ordinal`] (`registerInstructions`).
    /// Slots with no behavior are `None`.
    pub fn register_instructions(floats: Option<Arc<FloatFormatSet>>) -> Vec<Option<OpBehavior>> {
        let mut inst: Vec<Option<OpBehavior>> = vec![None; OpCode::CpuiMax.ordinal()];
        for (i, slot) in inst.iter_mut().enumerate() {
            let Some(opc) = OpCode::from_ordinal(i) else { continue };
            *slot = match opc {
                // C++ registers the base class for these two (the real behaviors belong to
                // the TypeOp objects).
                OpCode::CpuiPtradd | OpCode::CpuiPtrsub => Some(OpBehavior::base(opc, false, false)),
                _ => OpBehavior::for_opcode(opc, floats.clone()),
            };
        }
        inst
    }

    /// The opcode this behavior implements (`getOpcode`).
    pub fn opcode(&self) -> OpCode {
        self.opcode
    }

    /// `true` if the operation is not a normal unary or binary op (`isSpecial`).
    pub fn is_special(&self) -> bool {
        self.is_special
    }

    /// `true` if the operation takes one input (`isUnary`).
    pub fn is_unary(&self) -> bool {
        self.is_unary
    }

    fn name(&self) -> &'static str {
        self.opcode.name().unwrap_or("?")
    }

    fn float_format(&self, size: i32) -> Option<&FloatFormat> {
        self.floats.as_ref().and_then(|f| f.get(size))
    }

    fn unimplemented(&self, arity: &str) -> EvaluationError {
        EvaluationError::new(format!("{arity} emulation unimplemented for {}", self.name()))
    }

    /// Evaluate the operation on one input (`evaluateUnary`).
    pub fn evaluate_unary(&self, sizeout: i32, sizein: i32, in1: u64) -> EvalResult {
        use OpCode::*;
        if self.base_only {
            return Err(self.unimplemented("Unary"));
        }
        let float = |size: i32| self.float_format(size);
        let res = match self.opcode {
            CpuiCopy | CpuiIntZext => in1,
            CpuiIntSext => sign_extend_sized(in1, sizein, sizeout),
            CpuiInt2comp => uintb_negate(in1.wrapping_sub(1), sizein),
            CpuiIntNegate => uintb_negate(in1, sizein),
            CpuiBoolNegate => in1 ^ 1,
            CpuiPopcount => popcount(in1) as u64,
            CpuiLzcount => (count_leading_zeros(in1) as i64)
                .wrapping_sub(8 * (8i64.wrapping_sub(sizein as i64))) as u64,
            CpuiFloatNan => match float(sizein) {
                Some(f) => f.op_nan(in1),
                None => return Err(self.unimplemented("Unary")),
            },
            CpuiFloatNeg => match float(sizein) {
                Some(f) => f.op_neg(in1),
                None => return Err(self.unimplemented("Unary")),
            },
            CpuiFloatAbs => match float(sizein) {
                Some(f) => f.op_abs(in1),
                None => return Err(self.unimplemented("Unary")),
            },
            CpuiFloatSqrt => match float(sizein) {
                Some(f) => f.op_sqrt(in1),
                None => return Err(self.unimplemented("Unary")),
            },
            CpuiFloatInt2float => match float(sizeout) {
                Some(f) => f.op_int2float(in1, sizein),
                None => return Err(self.unimplemented("Unary")),
            },
            CpuiFloatFloat2float => match (float(sizeout), float(sizein)) {
                (Some(out), Some(inp)) => inp.op_float2float(in1, out),
                _ => return Err(self.unimplemented("Unary")),
            },
            CpuiFloatTrunc => match float(sizein) {
                Some(f) => f.op_trunc(in1, sizeout),
                None => return Err(self.unimplemented("Unary")),
            },
            CpuiFloatCeil => match float(sizein) {
                Some(f) => f.op_ceil(in1),
                None => return Err(self.unimplemented("Unary")),
            },
            CpuiFloatFloor => match float(sizein) {
                Some(f) => f.op_floor(in1),
                None => return Err(self.unimplemented("Unary")),
            },
            CpuiFloatRound => match float(sizein) {
                Some(f) => f.op_round(in1),
                None => return Err(self.unimplemented("Unary")),
            },
            _ => return Err(self.unimplemented("Unary")),
        };
        Ok(res)
    }

    /// Evaluate the operation on two inputs (`evaluateBinary`).
    pub fn evaluate_binary(&self, sizeout: i32, sizein: i32, in1: u64, in2: u64) -> EvalResult {
        use OpCode::*;
        if self.base_only {
            return Err(self.unimplemented("Binary"));
        }
        let res = match self.opcode {
            CpuiIntEqual => (in1 == in2) as u64,
            CpuiIntNotequal => (in1 != in2) as u64,
            CpuiIntSless | CpuiIntSlessequal => {
                if sizein <= 0 {
                    0
                } else {
                    let mask = shl(0x80, 8 * (sizein as i64 - 1));
                    let bit1 = in1 & mask; // Get the sign bits
                    let bit2 = in2 & mask;
                    if bit1 != bit2 {
                        (bit1 != 0) as u64
                    } else if self.opcode == CpuiIntSless {
                        (in1 < in2) as u64
                    } else {
                        (in1 <= in2) as u64
                    }
                }
            }
            CpuiIntLess => (in1 < in2) as u64,
            CpuiIntLessequal => (in1 <= in2) as u64,
            CpuiIntAdd => in1.wrapping_add(in2) & calc_mask(sizeout),
            CpuiIntSub => in1.wrapping_sub(in2) & calc_mask(sizeout),
            CpuiIntCarry => (in1 > (in1.wrapping_add(in2) & calc_mask(sizein))) as u64,
            CpuiIntScarry => {
                let res = in1.wrapping_add(in2);
                let sa = sizein as i64 * 8 - 1;
                let a = (shr(in1, sa) & 1) as u32; // Grab sign bit
                let b = (shr(in2, sa) & 1) as u32;
                let mut r = (shr(res, sa) & 1) as u32;
                r ^= a;
                let mut a = a;
                a ^= b;
                a ^= 1;
                r &= a;
                r as u64
            }
            CpuiIntSborrow => {
                let res = in1.wrapping_sub(in2);
                let sa = sizein as i64 * 8 - 1;
                let mut a = (shr(in1, sa) & 1) as u32; // Grab sign bit
                let b = (shr(in2, sa) & 1) as u32;
                let mut r = (shr(res, sa) & 1) as u32;
                a ^= r;
                r ^= b;
                r ^= 1;
                a &= r;
                a as u64
            }
            CpuiIntXor | CpuiBoolXor => in1 ^ in2,
            CpuiIntAnd | CpuiBoolAnd => in1 & in2,
            CpuiIntOr | CpuiBoolOr => in1 | in2,
            CpuiIntLeft => {
                if in2 >= (sizeout as i64).wrapping_mul(8) as u64 {
                    0
                } else {
                    shl(in1, in2 as i64) & calc_mask(sizeout)
                }
            }
            CpuiIntRight => {
                if in2 >= (sizeout as i64).wrapping_mul(8) as u64 {
                    0
                } else {
                    shr(in1 & calc_mask(sizeout), in2 as i64)
                }
            }
            CpuiIntSright => {
                if in2 >= (8 * sizeout as i64) as u64 {
                    if signbit_negative(in1, sizein) {
                        calc_mask(sizeout)
                    } else {
                        0
                    }
                } else if signbit_negative(in1, sizein) {
                    let mut res = shr(in1, in2 as i64);
                    let mut mask = calc_mask(sizein);
                    mask = shr(mask, in2 as i64) ^ mask;
                    res |= mask;
                    res
                } else {
                    shr(in1, in2 as i64)
                }
            }
            CpuiIntMult => in1.wrapping_mul(in2) & calc_mask(sizeout),
            CpuiIntDiv => {
                if in2 == 0 {
                    return Err(EvaluationError::new("Divide by 0"));
                }
                in1 / in2
            }
            CpuiIntSdiv => {
                if in2 == 0 {
                    return Err(EvaluationError::new("Divide by 0"));
                }
                let num = sign_extend(in1 as i64, 8 * sizein - 1); // Convert to signed
                let denom = sign_extend(in2 as i64, 8 * sizein - 1);
                if denom == 0 {
                    return Err(EvaluationError::new("Divide by 0"));
                }
                let sres = num.wrapping_div(denom); // Do the signed division
                zero_extend(sres, 8 * sizeout - 1) as u64 // Cut to size, recast as unsigned
            }
            CpuiIntRem => {
                if in2 == 0 {
                    return Err(EvaluationError::new("Remainder by 0"));
                }
                in1 % in2
            }
            CpuiIntSrem => {
                if in2 == 0 {
                    return Err(EvaluationError::new("Remainder by 0"));
                }
                let val = sign_extend(in1 as i64, 8 * sizein - 1); // Convert inputs to signed
                let modv = sign_extend(in2 as i64, 8 * sizein - 1);
                if modv == 0 {
                    return Err(EvaluationError::new("Remainder by 0"));
                }
                let sres = val.wrapping_rem(modv); // Do the remainder
                zero_extend(sres, 8 * sizeout - 1) as u64 // Convert back to unsigned
            }
            CpuiFloatEqual => match self.float_format(sizein) {
                Some(f) => f.op_equal(in1, in2),
                None => return Err(self.unimplemented("Binary")),
            },
            CpuiFloatNotequal => match self.float_format(sizein) {
                Some(f) => f.op_not_equal(in1, in2),
                None => return Err(self.unimplemented("Binary")),
            },
            CpuiFloatLess => match self.float_format(sizein) {
                Some(f) => f.op_less(in1, in2),
                None => return Err(self.unimplemented("Binary")),
            },
            CpuiFloatLessequal => match self.float_format(sizein) {
                Some(f) => f.op_less_equal(in1, in2),
                None => return Err(self.unimplemented("Binary")),
            },
            CpuiFloatAdd => match self.float_format(sizein) {
                Some(f) => f.op_add(in1, in2),
                None => return Err(self.unimplemented("Binary")),
            },
            CpuiFloatDiv => match self.float_format(sizein) {
                Some(f) => f.op_div(in1, in2),
                None => return Err(self.unimplemented("Binary")),
            },
            CpuiFloatMult => match self.float_format(sizein) {
                Some(f) => f.op_mult(in1, in2),
                None => return Err(self.unimplemented("Binary")),
            },
            CpuiFloatSub => match self.float_format(sizein) {
                Some(f) => f.op_sub(in1, in2),
                None => return Err(self.unimplemented("Binary")),
            },
            CpuiPiece => shl(in1, (sizeout as i64 - sizein as i64) * 8) | in2,
            CpuiSubpiece => {
                if in2 >= 8 {
                    0
                } else {
                    shr(in1, in2 as i64 * 8) & calc_mask(sizeout)
                }
            }
            CpuiPtrsub => in1.wrapping_add(in2) & calc_mask(sizeout),
            _ => return Err(self.unimplemented("Binary")),
        };
        Ok(res)
    }

    /// Evaluate the operation on three inputs (`evaluateTernary`).
    pub fn evaluate_ternary(
        &self,
        sizeout: i32,
        _sizein: i32,
        in1: u64,
        in2: u64,
        in3: u64,
    ) -> EvalResult {
        if !self.base_only && self.opcode == OpCode::CpuiPtradd {
            return Ok(in1.wrapping_add(in2.wrapping_mul(in3)) & calc_mask(sizeout));
        }
        Err(self.unimplemented("Ternary"))
    }

    /// Given the output value and the value of the other input, recover the input at `slot`
    /// (`recoverInputBinary`).
    pub fn recover_input_binary(
        &self,
        slot: i32,
        sizeout: i32,
        out: u64,
        sizein: i32,
        input: u64,
    ) -> EvalResult {
        use OpCode::*;
        let cannot = || {
            EvaluationError::new("Cannot recover input parameter without loss of information")
        };
        if self.base_only {
            return Err(cannot());
        }
        match self.opcode {
            CpuiIntAdd => Ok(out.wrapping_sub(input) & calc_mask(sizeout)),
            CpuiIntSub => {
                let res = if slot == 0 {
                    input.wrapping_add(out)
                } else {
                    input.wrapping_sub(out)
                };
                Ok(res & calc_mask(sizeout))
            }
            CpuiIntLeft => {
                if slot != 0 || input >= (8 * sizeout as i64) as u64 {
                    return Err(cannot());
                }
                let sa = input as i64;
                if (shl(out, 8 * sizeout as i64 - sa) & calc_mask(sizeout)) != 0 {
                    return Err(EvaluationError::new(
                        "Output is not in range of left shift operation",
                    ));
                }
                Ok(shr(out, sa))
            }
            CpuiIntRight => {
                if slot != 0 || input >= (8 * sizeout as i64) as u64 {
                    return Err(cannot());
                }
                let sa = input as i64;
                if shr(out, 8 * sizein as i64 - sa) != 0 {
                    return Err(EvaluationError::new(
                        "Output is not in range of right shift operation",
                    ));
                }
                Ok(shl(out, sa))
            }
            CpuiIntSright => {
                if slot != 0 || input >= (8 * sizeout as i64) as u64 {
                    return Err(cannot());
                }
                let sa = input as i64;
                let mut testval = shr(out, sizein as i64 * 8 - sa - 1);
                let mut count = 0;
                for _ in 0..=sa {
                    if (testval & 1) != 0 {
                        count += 1;
                    }
                    testval >>= 1;
                }
                if count != sa + 1 {
                    return Err(EvaluationError::new(
                        "Output is not in range of right shift operation",
                    ));
                }
                Ok(shl(out, sa))
            }
            _ => Err(cannot()),
        }
    }

    /// Given the output value, recover the (only) input (`recoverInputUnary`).
    pub fn recover_input_unary(&self, sizeout: i32, out: u64, sizein: i32) -> EvalResult {
        use OpCode::*;
        if self.base_only {
            return Err(EvaluationError::new(
                "Cannot recover input parameter without loss of information",
            ));
        }
        match self.opcode {
            CpuiCopy => Ok(out),
            CpuiIntZext => {
                let mask = calc_mask(sizein);
                if (mask & out) != out {
                    return Err(EvaluationError::new("Output is not in range of zext operation"));
                }
                Ok(out)
            }
            CpuiIntSext => {
                let masklong = calc_mask(sizeout);
                let maskshort = calc_mask(sizein);
                if (out & (maskshort ^ (maskshort >> 1))) == 0 {
                    // Positive input
                    if (out & maskshort) != out {
                        return Err(EvaluationError::new(
                            "Output is not in range of sext operation",
                        ));
                    }
                } else {
                    // Negative input
                    if (out & (masklong ^ maskshort)) != (masklong ^ maskshort) {
                        return Err(EvaluationError::new(
                            "Output is not in range of sext operation",
                        ));
                    }
                }
                Ok(out & maskshort)
            }
            CpuiInt2comp => Ok(uintb_negate(out.wrapping_sub(1), sizein)),
            CpuiIntNegate => Ok(uintb_negate(out, sizein)),
            _ => Err(EvaluationError::new(
                "Cannot recover input parameter without loss of information",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use OpCode::*;

    fn floats() -> Arc<FloatFormatSet> {
        Arc::new(FloatFormatSet::with_defaults())
    }

    fn beh(op: OpCode) -> OpBehavior {
        OpBehavior::for_opcode(op, Some(floats())).expect("behavior")
    }

    fn bin(op: OpCode, so: i32, si: i32, a: u64, b: u64) -> u64 {
        beh(op).evaluate_binary(so, si, a, b).unwrap()
    }

    fn un(op: OpCode, so: i32, si: i32, a: u64) -> u64 {
        beh(op).evaluate_unary(so, si, a).unwrap()
    }

    #[test]
    fn registration_table_matches_cpp() {
        let table = OpBehavior::register_instructions(Some(floats()));
        assert_eq!(table.len(), CpuiMax.ordinal());
        // Blank and CPUI_UNUSED1 are never registered.
        assert!(table[DoNotUseMeIAmEnumElementZero.ordinal()].is_none());
        assert!(table[CpuiUnused1.ordinal()].is_none());
        let mut registered = 0;
        for (i, slot) in table.iter().enumerate() {
            if let Some(b) = slot {
                registered += 1;
                assert_eq!(b.opcode().ordinal(), i);
            }
        }
        // 73 entries are assigned in registerInstructions.
        assert_eq!(registered, 73);
        // flags
        for op in [CpuiLoad, CpuiStore, CpuiBranch, CpuiCbranch, CpuiBranchind, CpuiCall,
                   CpuiCallind, CpuiCallother, CpuiReturn, CpuiMultiequal, CpuiIndirect,
                   CpuiCast, CpuiSegmentop, CpuiCpoolref, CpuiNew] {
            let b = table[op.ordinal()].as_ref().unwrap();
            assert!(b.is_special() && !b.is_unary(), "{op:?}");
            assert!(b.evaluate_unary(1, 1, 0).is_err());
            assert!(b.evaluate_binary(1, 1, 0, 0).is_err());
        }
        for op in [CpuiPtradd, CpuiPtrsub, CpuiInsert, CpuiZpull, CpuiSpull] {
            let b = table[op.ordinal()].as_ref().unwrap();
            assert!(!b.is_special() && !b.is_unary(), "{op:?}");
        }
        for op in [CpuiCopy, CpuiIntZext, CpuiIntSext, CpuiInt2comp, CpuiIntNegate, CpuiBoolNegate,
                   CpuiFloatNan, CpuiFloatNeg, CpuiFloatAbs, CpuiFloatSqrt, CpuiFloatInt2float,
                   CpuiFloatFloat2float, CpuiFloatTrunc, CpuiFloatCeil, CpuiFloatFloor,
                   CpuiFloatRound, CpuiPopcount, CpuiLzcount] {
            let b = table[op.ordinal()].as_ref().unwrap();
            assert!(b.is_unary() && !b.is_special(), "{op:?}");
        }
        for op in [CpuiIntAdd, CpuiIntEqual, CpuiFloatAdd, CpuiPiece, CpuiSubpiece] {
            let b = table[op.ordinal()].as_ref().unwrap();
            assert!(!b.is_unary() && !b.is_special(), "{op:?}");
        }
        // PTRADD registers as the base class (no evaluation) but the real class evaluates.
        let reg = table[CpuiPtradd.ordinal()].as_ref().unwrap();
        assert!(reg.evaluate_ternary(8, 8, 1, 2, 3).is_err());
        assert_eq!(beh(CpuiPtradd).evaluate_ternary(8, 8, 1, 2, 3).unwrap(), 7);
    }

    #[test]
    fn opcodes_without_class() {
        assert!(OpBehavior::for_opcode(CpuiMax, None).is_none());
        assert!(OpBehavior::for_opcode(CpuiUnused1, None).is_none());
        assert!(OpBehavior::for_opcode(DoNotUseMeIAmEnumElementZero, None).is_none());
    }

    #[test]
    fn copy_and_extensions() {
        assert_eq!(un(CpuiCopy, 4, 4, 0x1234), 0x1234);
        assert_eq!(un(CpuiIntZext, 8, 1, 0xff), 0xff);
        assert_eq!(un(CpuiIntSext, 4, 1, 0xff), 0xffff_ffff);
        assert_eq!(un(CpuiIntSext, 8, 1, 0x7f), 0x7f);
        assert_eq!(un(CpuiIntSext, 8, 2, 0x8000), 0xffff_ffff_ffff_8000);
        assert_eq!(un(CpuiIntSext, 8, 4, 0x8000_0000), 0xffff_ffff_8000_0000);
        assert_eq!(un(CpuiIntSext, 2, 1, 0x80), 0xff80);
    }

    #[test]
    fn negation_family_at_all_sizes() {
        for size in [1, 2, 4, 8] {
            let mask = calc_mask(size);
            assert_eq!(un(CpuiInt2comp, size, size, 0), 0);
            assert_eq!(un(CpuiInt2comp, size, size, 1), mask);
            assert_eq!(un(CpuiInt2comp, size, size, mask), 1);
            assert_eq!(un(CpuiIntNegate, size, size, 0), mask);
            assert_eq!(un(CpuiIntNegate, size, size, mask), 0);
            assert_eq!(un(CpuiBoolNegate, 1, 1, 0), 1);
            assert_eq!(un(CpuiBoolNegate, 1, 1, 1), 0);
        }
        assert_eq!(un(CpuiInt2comp, 1, 1, 0x80), 0x80);
    }

    #[test]
    fn popcount_and_lzcount() {
        assert_eq!(un(CpuiPopcount, 1, 4, 0xffff_ffff), 32);
        assert_eq!(un(CpuiPopcount, 1, 1, 0), 0);
        assert_eq!(un(CpuiLzcount, 1, 1, 0), 8);
        assert_eq!(un(CpuiLzcount, 1, 1, 1), 7);
        assert_eq!(un(CpuiLzcount, 1, 2, 0), 16);
        assert_eq!(un(CpuiLzcount, 1, 4, 0x8000_0000), 0);
        assert_eq!(un(CpuiLzcount, 1, 4, 0), 32);
        assert_eq!(un(CpuiLzcount, 1, 8, 0), 64);
        assert_eq!(un(CpuiLzcount, 1, 8, 1), 63);
    }

    #[test]
    fn comparisons_at_all_sizes() {
        for size in [1, 2, 4, 8] {
            let mask = calc_mask(size);
            let min = calc_int_min_for(size);
            let max = mask >> 1;
            assert_eq!(bin(CpuiIntEqual, 1, size, 5, 5), 1);
            assert_eq!(bin(CpuiIntNotequal, 1, size, 5, 5), 0);
            assert_eq!(bin(CpuiIntLess, 1, size, 0, mask), 1);
            assert_eq!(bin(CpuiIntLess, 1, size, mask, 0), 0);
            assert_eq!(bin(CpuiIntLessequal, 1, size, mask, mask), 1);
            assert_eq!(bin(CpuiIntSless, 1, size, mask, 0), 1); // -1 < 0
            assert_eq!(bin(CpuiIntSless, 1, size, 0, mask), 0);
            assert_eq!(bin(CpuiIntSless, 1, size, min, max), 1);
            assert_eq!(bin(CpuiIntSless, 1, size, max, min), 0);
            assert_eq!(bin(CpuiIntSless, 1, size, 3, 3), 0);
            assert_eq!(bin(CpuiIntSlessequal, 1, size, 3, 3), 1);
            assert_eq!(bin(CpuiIntSlessequal, 1, size, min, min), 1);
            assert_eq!(bin(CpuiIntSlessequal, 1, size, max, min), 0);
            assert_eq!(bin(CpuiIntSlessequal, 1, size, mask, 0), 1);
        }
        // sizein <= 0 is false for the signed comparisons.
        assert_eq!(bin(CpuiIntSless, 1, 0, 1, 2), 0);
        assert_eq!(bin(CpuiIntSlessequal, 1, 0, 1, 1), 0);
    }

    fn calc_int_min_for(size: i32) -> u64 {
        1u64 << (size * 8 - 1)
    }

    #[test]
    fn add_sub_mult_mask_to_output() {
        for size in [1, 2, 4, 8] {
            let mask = calc_mask(size);
            assert_eq!(bin(CpuiIntAdd, size, size, mask, 1), 0);
            assert_eq!(bin(CpuiIntAdd, size, size, mask, mask), mask - 1);
            assert_eq!(bin(CpuiIntSub, size, size, 0, 1), mask);
            assert_eq!(bin(CpuiIntSub, size, size, 5, 3), 2);
            assert_eq!(bin(CpuiIntMult, size, size, mask, mask), 1);
            assert_eq!(bin(CpuiIntMult, size, size, 2, calc_int_min_for(size)), 0);
        }
        // Result is cut to the output size, not the input size.
        assert_eq!(bin(CpuiIntAdd, 1, 4, 0x1ff, 1), 0);
        assert_eq!(bin(CpuiIntMult, 2, 4, 0x1_0001, 0x1_0001), 1);
    }

    #[test]
    fn carry_overflow_ops() {
        for size in [1, 2, 4, 8] {
            let mask = calc_mask(size);
            let min = calc_int_min_for(size);
            let max = mask >> 1;
            assert_eq!(bin(CpuiIntCarry, 1, size, mask, 1), 1);
            assert_eq!(bin(CpuiIntCarry, 1, size, mask - 1, 1), 0);
            assert_eq!(bin(CpuiIntCarry, 1, size, 0, 0), 0);
            assert_eq!(bin(CpuiIntScarry, 1, size, max, 1), 1);
            assert_eq!(bin(CpuiIntScarry, 1, size, min, mask), 1); // MIN + -1
            assert_eq!(bin(CpuiIntScarry, 1, size, mask, 1), 0);
            assert_eq!(bin(CpuiIntScarry, 1, size, 1, 1), 0);
            assert_eq!(bin(CpuiIntSborrow, 1, size, min, 1), 1); // MIN - 1
            assert_eq!(bin(CpuiIntSborrow, 1, size, max, mask), 1); // MAX - -1
            assert_eq!(bin(CpuiIntSborrow, 1, size, 0, 1), 0);
            assert_eq!(bin(CpuiIntSborrow, 1, size, 5, 5), 0);
        }
    }

    #[test]
    fn logic_ops() {
        assert_eq!(bin(CpuiIntXor, 4, 4, 0xf0f0, 0xff00), 0x0ff0);
        assert_eq!(bin(CpuiIntAnd, 4, 4, 0xf0f0, 0xff00), 0xf000);
        assert_eq!(bin(CpuiIntOr, 4, 4, 0xf0f0, 0xff00), 0xfff0);
        assert_eq!(bin(CpuiBoolXor, 1, 1, 1, 1), 0);
        assert_eq!(bin(CpuiBoolAnd, 1, 1, 1, 0), 0);
        assert_eq!(bin(CpuiBoolOr, 1, 1, 1, 0), 1);
    }

    #[test]
    fn shifts_boundaries() {
        for size in [1, 2, 4, 8] {
            let bits = (size * 8) as u64;
            let mask = calc_mask(size);
            assert_eq!(bin(CpuiIntLeft, size, size, 1, 0), 1);
            assert_eq!(bin(CpuiIntLeft, size, size, 1, bits - 1), 1u64 << (bits - 1));
            assert_eq!(bin(CpuiIntLeft, size, size, 1, bits), 0);
            assert_eq!(bin(CpuiIntLeft, size, size, mask, bits + 5), 0);
            assert_eq!(bin(CpuiIntLeft, size, size, 1, u64::MAX), 0);
            assert_eq!(bin(CpuiIntLeft, size, size, mask, 1), mask & !1);
            assert_eq!(bin(CpuiIntRight, size, size, mask, bits - 1), 1);
            assert_eq!(bin(CpuiIntRight, size, size, mask, bits), 0);
            assert_eq!(bin(CpuiIntRight, size, size, mask, 64), 0);
            assert_eq!(bin(CpuiIntRight, size, size, mask, u64::MAX), 0);
            // sright
            let neg = calc_int_min_for(size);
            assert_eq!(bin(CpuiIntSright, size, size, neg, bits - 1), mask);
            assert_eq!(bin(CpuiIntSright, size, size, neg, bits), mask);
            assert_eq!(bin(CpuiIntSright, size, size, neg, 200), mask);
            assert_eq!(bin(CpuiIntSright, size, size, neg - 1, bits), 0);
            assert_eq!(bin(CpuiIntSright, size, size, mask >> 1, 1), mask >> 2);
            assert_eq!(bin(CpuiIntSright, size, size, neg, 1), neg | (neg >> 1));
            assert_eq!(bin(CpuiIntSright, size, size, neg, 0), neg);
        }
        // shift distance uses the output size, value the input size, as in C++
        assert_eq!(bin(CpuiIntLeft, 4, 1, 1, 31), 1 << 31);
        assert_eq!(bin(CpuiIntRight, 4, 1, 0xff00, 4), 0xff0);
        assert_eq!(bin(CpuiIntRight, 1, 4, 0xff00, 4), 0); // value is cut to the output size first
    }

    #[test]
    fn division_and_remainder() {
        for size in [1, 2, 4, 8] {
            let mask = calc_mask(size);
            let min = calc_int_min_for(size);
            assert_eq!(bin(CpuiIntDiv, size, size, 7, 2), 3);
            assert_eq!(bin(CpuiIntRem, size, size, 7, 2), 1);
            assert_eq!(bin(CpuiIntDiv, size, size, mask, 1), mask);
            assert_eq!(bin(CpuiIntRem, size, size, mask, mask), 0);
            assert_eq!(bin(CpuiIntSdiv, size, size, mask - 6, 2), mask - 2); // -7 / 2 = -3
            assert_eq!(bin(CpuiIntSrem, size, size, mask - 6, 2), mask); // -7 % 2 = -1
            assert_eq!(bin(CpuiIntSdiv, size, size, 7, mask - 1), mask - 2); // 7 / -2 = -3
            assert_eq!(bin(CpuiIntSrem, size, size, 7, mask - 1), 1);
            // MIN / -1 wraps to MIN rather than faulting
            assert_eq!(bin(CpuiIntSdiv, size, size, min, mask), min);
            assert_eq!(bin(CpuiIntSrem, size, size, min, mask), 0);
            for op in [CpuiIntDiv, CpuiIntSdiv, CpuiIntRem, CpuiIntSrem] {
                let e = beh(op).evaluate_binary(size, size, 5, 0).unwrap_err();
                assert!(e.0.ends_with("by 0"), "{e}");
            }
        }
        // Output size differs from input size: result cut to the output size.
        assert_eq!(bin(CpuiIntSdiv, 2, 1, 0x80, 1), 0xff80); // -128 / 1, kept to 16 bits
        // A divisor that is nonzero but zero within the input size is a divide by 0.
        assert!(beh(CpuiIntSdiv).evaluate_binary(1, 1, 5, 0x100).is_err());
        assert!(beh(CpuiIntSrem).evaluate_binary(1, 1, 5, 0x100).is_err());
        // The unsigned operations do not look at the sizes.
        assert_eq!(bin(CpuiIntDiv, 1, 1, 0x100, 0x10), 0x10);
    }

    #[test]
    fn piece_and_subpiece() {
        assert_eq!(bin(CpuiPiece, 4, 2, 0xabcd, 0x1234), 0xabcd_1234);
        assert_eq!(bin(CpuiPiece, 2, 1, 0xab, 0xcd), 0xabcd);
        assert_eq!(bin(CpuiPiece, 8, 4, 0xdead_beef, 0xcafe_babe), 0xdead_beef_cafe_babe);
        assert_eq!(bin(CpuiSubpiece, 2, 4, 0xdead_beef, 0), 0xbeef);
        assert_eq!(bin(CpuiSubpiece, 2, 4, 0xdead_beef, 2), 0xdead);
        assert_eq!(bin(CpuiSubpiece, 1, 8, 0xdead_beef_cafe_babe, 7), 0xde);
        assert_eq!(bin(CpuiSubpiece, 4, 8, 0xdead_beef_cafe_babe, 4), 0xdead_beef);
        // offset of a full word or more reads nothing
        assert_eq!(bin(CpuiSubpiece, 1, 8, u64::MAX, 8), 0);
        assert_eq!(bin(CpuiSubpiece, 1, 8, u64::MAX, 100), 0);
    }

    #[test]
    fn pointer_ops() {
        assert_eq!(bin(CpuiPtrsub, 4, 4, 0xffff_fff0, 0x20), 0x10);
        let ptradd = beh(CpuiPtradd);
        assert_eq!(ptradd.evaluate_ternary(4, 4, 0x1000, 3, 8).unwrap(), 0x1018);
        assert_eq!(ptradd.evaluate_ternary(2, 4, 0xffff, 1, 1).unwrap(), 0);
        assert!(ptradd.evaluate_binary(4, 4, 1, 1).is_err());
    }

    #[test]
    fn float_ops_via_behavior() {
        let one = 0x3f80_0000u64;
        let two = 0x4000_0000u64;
        assert_eq!(bin(CpuiFloatAdd, 4, 4, one, one), two);
        assert_eq!(bin(CpuiFloatSub, 4, 4, two, one), one);
        assert_eq!(bin(CpuiFloatMult, 4, 4, two, two), 0x4080_0000);
        assert_eq!(bin(CpuiFloatDiv, 4, 4, one, two), 0x3f00_0000);
        assert_eq!(bin(CpuiFloatLess, 1, 4, one, two), 1);
        assert_eq!(bin(CpuiFloatLessequal, 1, 4, two, two), 1);
        assert_eq!(bin(CpuiFloatEqual, 1, 4, one, two), 0);
        assert_eq!(bin(CpuiFloatNotequal, 1, 4, one, two), 1);
        assert_eq!(un(CpuiFloatNeg, 4, 4, one), 0xbf80_0000);
        assert_eq!(un(CpuiFloatAbs, 4, 4, 0xbf80_0000), one);
        assert_eq!(un(CpuiFloatSqrt, 4, 4, 0x4080_0000), two);
        assert_eq!(un(CpuiFloatNan, 1, 4, 0x7fc0_0000), 1);
        assert_eq!(un(CpuiFloatInt2float, 4, 2, 0xffff), 0xbf80_0000); // -1
        assert_eq!(un(CpuiFloatInt2float, 8, 4, 2), 0x4000_0000_0000_0000);
        assert_eq!(un(CpuiFloatFloat2float, 8, 4, one), 0x3ff0_0000_0000_0000);
        assert_eq!(un(CpuiFloatFloat2float, 4, 8, 0x3ff0_0000_0000_0000), one);
        assert_eq!(un(CpuiFloatTrunc, 4, 4, 0xc020_0000), 0xffff_fffe); // -2.5 truncates to -2
        assert_eq!(un(CpuiFloatCeil, 4, 4, 0x3fc0_0000), two);
        assert_eq!(un(CpuiFloatFloor, 4, 4, 0x3fc0_0000), one);
        assert_eq!(un(CpuiFloatRound, 4, 4, 0x3fc0_0000), two);
    }

    #[test]
    fn float_ops_without_format_are_unimplemented() {
        let none = OpBehavior::for_opcode(CpuiFloatAdd, None).unwrap();
        let e = none.evaluate_binary(4, 4, 0, 0).unwrap_err();
        assert_eq!(e.0, "Binary emulation unimplemented for FLOAT_ADD");
        let neg = OpBehavior::for_opcode(CpuiFloatNeg, Some(floats())).unwrap();
        // size 2 has no format
        assert_eq!(
            neg.evaluate_unary(2, 2, 0).unwrap_err().0,
            "Unary emulation unimplemented for FLOAT_NEG"
        );
        // float2float needs both formats
        let f2f = OpBehavior::for_opcode(CpuiFloatFloat2float, Some(floats())).unwrap();
        assert!(f2f.evaluate_unary(8, 2, 0).is_err());
        assert!(f2f.evaluate_unary(2, 8, 0).is_err());
    }

    #[test]
    fn wrong_arity_is_an_error() {
        let e = beh(CpuiIntAdd).evaluate_unary(4, 4, 1).unwrap_err();
        assert_eq!(e.0, "Unary emulation unimplemented for INT_ADD");
        let e = beh(CpuiCopy).evaluate_binary(4, 4, 1, 1).unwrap_err();
        assert_eq!(e.0, "Binary emulation unimplemented for COPY");
        let e = beh(CpuiIntAdd).evaluate_ternary(4, 4, 1, 1, 1).unwrap_err();
        assert_eq!(e.0, "Ternary emulation unimplemented for INT_ADD");
    }

    #[test]
    fn recover_unary() {
        assert_eq!(beh(CpuiCopy).recover_input_unary(4, 9, 4).unwrap(), 9);
        assert_eq!(beh(CpuiIntZext).recover_input_unary(4, 0xff, 1).unwrap(), 0xff);
        assert!(beh(CpuiIntZext).recover_input_unary(4, 0x100, 1).is_err());
        assert_eq!(beh(CpuiIntSext).recover_input_unary(4, 0xffff_ff80, 1).unwrap(), 0x80);
        assert_eq!(beh(CpuiIntSext).recover_input_unary(4, 0x7f, 1).unwrap(), 0x7f);
        assert!(beh(CpuiIntSext).recover_input_unary(4, 0x80, 1).is_err());
        assert!(beh(CpuiIntSext).recover_input_unary(4, 0xff00_0000, 1).is_err());
        assert!(beh(CpuiIntSext).recover_input_unary(4, 0x100, 1).is_err());
        assert_eq!(beh(CpuiInt2comp).recover_input_unary(4, 0xffff_ffff, 4).unwrap(), 1);
        assert_eq!(beh(CpuiIntNegate).recover_input_unary(4, 0xffff_fff0, 4).unwrap(), 0xf);
        assert!(beh(CpuiPopcount).recover_input_unary(4, 1, 4).is_err());
        assert!(beh(CpuiIntAdd).recover_input_unary(4, 1, 4).is_err());
    }

    #[test]
    fn recover_binary() {
        let add = beh(CpuiIntAdd);
        assert_eq!(add.recover_input_binary(0, 4, 3, 4, 5).unwrap(), 0xffff_fffe);
        assert_eq!(add.recover_input_binary(1, 4, 8, 4, 5).unwrap(), 3);
        let sub = beh(CpuiIntSub);
        assert_eq!(sub.recover_input_binary(0, 4, 3, 4, 5).unwrap(), 8); // x - 5 = 3
        assert_eq!(sub.recover_input_binary(1, 4, 3, 4, 5).unwrap(), 2); // 5 - x = 3
        assert_eq!(sub.recover_input_binary(1, 4, 6, 4, 5).unwrap(), 0xffff_ffff);
        let left = beh(CpuiIntLeft);
        assert_eq!(left.recover_input_binary(0, 4, 0x50, 4, 4).unwrap(), 5);
        assert!(left.recover_input_binary(0, 4, 0x51, 4, 8).is_err()); // bits lost
        assert!(left.recover_input_binary(1, 4, 0x50, 4, 4).is_err()); // slot 1
        assert!(left.recover_input_binary(0, 4, 0x50, 4, 32).is_err()); // shift too big
        let right = beh(CpuiIntRight);
        assert_eq!(right.recover_input_binary(0, 4, 5, 4, 4).unwrap(), 0x50);
        assert!(right.recover_input_binary(0, 4, 0x1_0000_0000, 4, 4).is_err());
        assert!(right.recover_input_binary(1, 4, 5, 4, 4).is_err());
        let sright = beh(CpuiIntSright);
        assert_eq!(sright.recover_input_binary(0, 4, 0xffff_fff8, 4, 4).unwrap(), 0xf_ffff_ff80);
        assert!(sright.recover_input_binary(0, 4, 5, 4, 4).is_err()); // positive: not 5 sign bits
        assert!(sright.recover_input_binary(0, 4, 0x7000_0000, 4, 4).is_err());
        assert!(beh(CpuiIntMult).recover_input_binary(0, 4, 5, 4, 4).is_err());
        assert!(beh(CpuiIntXor).recover_input_binary(0, 4, 5, 4, 4).is_err());
    }

    #[test]
    fn evaluation_error_converts_to_core_error() {
        let e: CoreError = EvaluationError::new("Divide by 0").into();
        assert_eq!(e.to_string(), "Divide by 0");
    }
}
