//! [`TypeOp`], the table of op-code information, and its construction (`TypeOp::TypeOp`, every
//! `TypeOp*` constructor, `registerInstructions`, `selectJavaOperators`).

use std::sync::Arc;

use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::float_format::FloatFormatSet;
use crate::decompiler::core::ir::op_flags::op_flags as f;
use crate::decompiler::core::ir::OpId;
use crate::decompiler::core::op_behavior::{EvalResult, EvaluationError, OpBehavior};
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::context::TypeOpContext;

/// The additional per-op-code properties (`TypeOp::inherits_sign` ... `floatingpoint_op`).
pub mod typeop_flags {
    /// Operator token inherits signedness from its inputs.
    pub const INHERITS_SIGN: u32 = 1;
    /// Only inherits sign from the first operand, not the second.
    pub const INHERITS_SIGN_ZERO: u32 = 2;
    /// Shift operation.
    pub const SHIFT_OP: u32 = 4;
    /// Operation involving addition, multiplication, or division.
    pub const ARITHMETIC_OP: u32 = 8;
    /// Logical operation.
    pub const LOGICAL_OP: u32 = 0x10;
    /// Floating-point operation.
    pub const FLOATINGPOINT_OP: u32 = 0x20;
}

use typeop_flags as t;

/// Which of the three generic C++ base classes an op-code's `TypeOp` derives from.
///
/// `TypeOpBinary`, `TypeOpUnary` and `TypeOpFunc` differ only in `printRaw`; all three type their
/// output and inputs with one meta-type each. A `Plain` op-code derives from `TypeOp` itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeOpClass {
    /// Derives from `TypeOp` directly: the default (size-only, unknown) types.
    Plain,
    /// `TypeOpBinary`: `out = in0 op in1`.
    Binary,
    /// `TypeOpUnary`: `out = op in0`.
    Unary,
    /// `TypeOpFunc`: `out = op(in0, ...)`.
    Func,
}

/// Information about one p-code op-code: its display symbol, static properties, behavior, and the
/// data-type rules of its inputs and output (`TypeOp` and all its subclasses).
///
/// The methods that need an op ([`get_output_local`](Self::get_output_local),
/// [`propagate_type`](Self::propagate_type), ...) are in the sibling modules; they take a
/// [`TypeOpContext`].
#[derive(Clone, Debug)]
pub struct TypeOp {
    pub(super) opcode: OpCode,
    pub(super) name: String,
    pub(super) class: TypeOpClass,
    pub(super) metaout: Metatype,
    pub(super) metain: Metatype,
    pub(super) opflags: u32,
    pub(super) addlflags: u32,
    pub(super) behave: Option<OpBehavior>,
    /// Size of a near (truncated) pointer, `PIECE`/`SUBPIECE` only (`nearPointerSize`).
    pub(super) near_pointer_size: i32,
    /// Size of a far (extended) pointer, `PIECE`/`SUBPIECE` only (`farPointerSize`).
    pub(super) far_pointer_size: i32,
}

/// The constructor data of one op-code: what each `TypeOp*` constructor assigns.
struct Spec {
    name: &'static str,
    class: TypeOpClass,
    metaout: Metatype,
    metain: Metatype,
    opflags: u32,
    addlflags: u32,
}

fn plain(name: &'static str, opflags: u32, addlflags: u32) -> Spec {
    Spec {
        name,
        class: TypeOpClass::Plain,
        metaout: Metatype::Unknown,
        metain: Metatype::Unknown,
        opflags,
        addlflags,
    }
}

fn classed(
    class: TypeOpClass,
    name: &'static str,
    metaout: Metatype,
    metain: Metatype,
    opflags: u32,
    addlflags: u32,
) -> Spec {
    Spec { name, class, metaout, metain, opflags, addlflags }
}

/// The constructor of the `TypeOp*` class for `opc`, or `None` for the op-codes without one.
fn spec(opc: OpCode) -> Option<Spec> {
    use Metatype as M;
    use OpCode::*;
    use TypeOpClass::{Binary as B, Func as F, Unary as U};
    let cmp_flags = f::BINARY | f::BOOLOUTPUT | f::COMMUTATIVE;
    let s = match opc {
        CpuiCopy => plain("copy", f::UNARY | f::NOCOLLAPSE, 0),
        CpuiLoad => plain("load", f::SPECIAL | f::NOCOLLAPSE, 0),
        CpuiStore => plain("store", f::SPECIAL | f::NOCOLLAPSE, 0),
        CpuiBranch => plain("goto", f::SPECIAL | f::BRANCH | f::CODEREF | f::NOCOLLAPSE, 0),
        CpuiCbranch => plain("goto", f::SPECIAL | f::BRANCH | f::CODEREF | f::NOCOLLAPSE, 0),
        CpuiBranchind => plain("switch", f::SPECIAL | f::BRANCH | f::NOCOLLAPSE, 0),
        CpuiCall => {
            plain("call", f::SPECIAL | f::CALL | f::HAS_CALLSPEC | f::CODEREF | f::NOCOLLAPSE, 0)
        }
        CpuiCallind => {
            plain("callind", f::SPECIAL | f::CALL | f::HAS_CALLSPEC | f::NOCOLLAPSE, 0)
        }
        CpuiCallother => plain("syscall", f::SPECIAL | f::CALL | f::NOCOLLAPSE, 0),
        CpuiReturn => {
            plain("return", f::SPECIAL | f::RETURNS | f::NOCOLLAPSE | f::RETURN_COPY, 0)
        }
        CpuiIntEqual => classed(B, "==", M::Bool, M::Int, cmp_flags, t::INHERITS_SIGN),
        CpuiIntNotequal => classed(B, "!=", M::Bool, M::Int, cmp_flags, t::INHERITS_SIGN),
        CpuiIntSless => {
            classed(B, "<", M::Bool, M::Int, f::BINARY | f::BOOLOUTPUT, t::INHERITS_SIGN)
        }
        CpuiIntSlessequal => {
            classed(B, "<=", M::Bool, M::Int, f::BINARY | f::BOOLOUTPUT, t::INHERITS_SIGN)
        }
        CpuiIntLess => {
            classed(B, "<", M::Bool, M::Uint, f::BINARY | f::BOOLOUTPUT, t::INHERITS_SIGN)
        }
        CpuiIntLessequal => {
            classed(B, "<=", M::Bool, M::Uint, f::BINARY | f::BOOLOUTPUT, t::INHERITS_SIGN)
        }
        CpuiIntZext => classed(F, "ZEXT", M::Uint, M::Uint, f::UNARY, 0),
        CpuiIntSext => classed(F, "SEXT", M::Int, M::Int, f::UNARY, 0),
        CpuiIntAdd => classed(
            B,
            "+",
            M::Int,
            M::Int,
            f::BINARY | f::COMMUTATIVE,
            t::ARITHMETIC_OP | t::INHERITS_SIGN,
        ),
        CpuiIntSub => {
            classed(B, "-", M::Int, M::Int, f::BINARY, t::ARITHMETIC_OP | t::INHERITS_SIGN)
        }
        CpuiIntCarry => classed(
            F,
            "CARRY",
            M::Bool,
            M::Uint,
            f::BINARY | f::COMMUTATIVE | f::BOOLOUTPUT,
            t::ARITHMETIC_OP,
        ),
        CpuiIntScarry => classed(
            F,
            "SCARRY",
            M::Bool,
            M::Int,
            f::BINARY | f::COMMUTATIVE | f::BOOLOUTPUT,
            t::ARITHMETIC_OP,
        ),
        CpuiIntSborrow => {
            classed(F, "SBORROW", M::Bool, M::Int, f::BINARY | f::BOOLOUTPUT, t::ARITHMETIC_OP)
        }
        CpuiInt2comp => {
            classed(U, "-", M::Int, M::Int, f::UNARY, t::ARITHMETIC_OP | t::INHERITS_SIGN)
        }
        CpuiIntNegate => {
            classed(U, "~", M::Uint, M::Uint, f::UNARY, t::LOGICAL_OP | t::INHERITS_SIGN)
        }
        CpuiIntXor => classed(
            B,
            "^",
            M::Uint,
            M::Uint,
            f::BINARY | f::COMMUTATIVE,
            t::LOGICAL_OP | t::INHERITS_SIGN,
        ),
        CpuiIntAnd => classed(
            B,
            "&",
            M::Uint,
            M::Uint,
            f::BINARY | f::COMMUTATIVE,
            t::LOGICAL_OP | t::INHERITS_SIGN,
        ),
        CpuiIntOr => classed(
            B,
            "|",
            M::Uint,
            M::Uint,
            f::BINARY | f::COMMUTATIVE,
            t::LOGICAL_OP | t::INHERITS_SIGN,
        ),
        CpuiIntLeft => classed(
            B,
            "<<",
            M::Int,
            M::Int,
            f::BINARY,
            t::INHERITS_SIGN | t::INHERITS_SIGN_ZERO | t::SHIFT_OP,
        ),
        CpuiIntRight => classed(
            B,
            ">>",
            M::Uint,
            M::Uint,
            f::BINARY,
            t::INHERITS_SIGN | t::INHERITS_SIGN_ZERO | t::SHIFT_OP,
        ),
        CpuiIntSright => classed(
            B,
            ">>",
            M::Int,
            M::Int,
            f::BINARY,
            t::INHERITS_SIGN | t::INHERITS_SIGN_ZERO | t::SHIFT_OP,
        ),
        CpuiIntMult => classed(
            B,
            "*",
            M::Int,
            M::Int,
            f::BINARY | f::COMMUTATIVE,
            t::ARITHMETIC_OP | t::INHERITS_SIGN,
        ),
        CpuiIntDiv => {
            classed(B, "/", M::Uint, M::Uint, f::BINARY, t::ARITHMETIC_OP | t::INHERITS_SIGN)
        }
        CpuiIntSdiv => {
            classed(B, "/", M::Int, M::Int, f::BINARY, t::ARITHMETIC_OP | t::INHERITS_SIGN)
        }
        CpuiIntRem => classed(
            B,
            "%",
            M::Uint,
            M::Uint,
            f::BINARY,
            t::ARITHMETIC_OP | t::INHERITS_SIGN | t::INHERITS_SIGN_ZERO,
        ),
        CpuiIntSrem => classed(
            B,
            "%",
            M::Int,
            M::Int,
            f::BINARY,
            t::ARITHMETIC_OP | t::INHERITS_SIGN | t::INHERITS_SIGN_ZERO,
        ),
        CpuiBoolNegate => {
            classed(U, "!", M::Bool, M::Bool, f::UNARY | f::BOOLOUTPUT, t::LOGICAL_OP)
        }
        CpuiBoolXor => classed(
            B,
            "^^",
            M::Bool,
            M::Bool,
            f::BINARY | f::COMMUTATIVE | f::BOOLOUTPUT,
            t::LOGICAL_OP,
        ),
        CpuiBoolAnd => classed(
            B,
            "&&",
            M::Bool,
            M::Bool,
            f::BINARY | f::COMMUTATIVE | f::BOOLOUTPUT,
            t::LOGICAL_OP,
        ),
        CpuiBoolOr => classed(
            B,
            "||",
            M::Bool,
            M::Bool,
            f::BINARY | f::COMMUTATIVE | f::BOOLOUTPUT,
            t::LOGICAL_OP,
        ),
        CpuiFloatEqual => classed(B, "==", M::Bool, M::Float, cmp_flags, t::FLOATINGPOINT_OP),
        CpuiFloatNotequal => classed(B, "!=", M::Bool, M::Float, cmp_flags, t::FLOATINGPOINT_OP),
        CpuiFloatLess => classed(
            B,
            "<",
            M::Bool,
            M::Float,
            f::BINARY | f::BOOLOUTPUT,
            t::FLOATINGPOINT_OP,
        ),
        CpuiFloatLessequal => classed(
            B,
            "<=",
            M::Bool,
            M::Float,
            f::BINARY | f::BOOLOUTPUT,
            t::FLOATINGPOINT_OP,
        ),
        CpuiFloatNan => {
            classed(F, "NAN", M::Bool, M::Float, f::UNARY | f::BOOLOUTPUT, t::FLOATINGPOINT_OP)
        }
        CpuiFloatAdd => classed(
            B,
            "+",
            M::Float,
            M::Float,
            f::BINARY | f::COMMUTATIVE,
            t::FLOATINGPOINT_OP,
        ),
        CpuiFloatDiv => classed(B, "/", M::Float, M::Float, f::BINARY, t::FLOATINGPOINT_OP),
        CpuiFloatMult => classed(
            B,
            "*",
            M::Float,
            M::Float,
            f::BINARY | f::COMMUTATIVE,
            t::FLOATINGPOINT_OP,
        ),
        CpuiFloatSub => classed(B, "-", M::Float, M::Float, f::BINARY, t::FLOATINGPOINT_OP),
        CpuiFloatNeg => classed(U, "-", M::Float, M::Float, f::UNARY, t::FLOATINGPOINT_OP),
        CpuiFloatAbs => classed(F, "ABS", M::Float, M::Float, f::UNARY, t::FLOATINGPOINT_OP),
        CpuiFloatSqrt => classed(F, "SQRT", M::Float, M::Float, f::UNARY, t::FLOATINGPOINT_OP),
        CpuiFloatInt2float => {
            classed(F, "INT2FLOAT", M::Float, M::Int, f::UNARY, t::FLOATINGPOINT_OP)
        }
        CpuiFloatFloat2float => {
            classed(F, "FLOAT2FLOAT", M::Float, M::Float, f::UNARY, t::FLOATINGPOINT_OP)
        }
        CpuiFloatTrunc => classed(F, "TRUNC", M::Int, M::Float, f::UNARY, t::FLOATINGPOINT_OP),
        CpuiFloatCeil => classed(F, "CEIL", M::Float, M::Float, f::UNARY, t::FLOATINGPOINT_OP),
        CpuiFloatFloor => classed(F, "FLOOR", M::Float, M::Float, f::UNARY, t::FLOATINGPOINT_OP),
        CpuiFloatRound => classed(F, "ROUND", M::Float, M::Float, f::UNARY, t::FLOATINGPOINT_OP),
        CpuiMultiequal => plain("?", f::SPECIAL | f::MARKER | f::NOCOLLAPSE, 0),
        CpuiIndirect => plain("[]", f::SPECIAL | f::MARKER | f::NOCOLLAPSE, 0),
        CpuiPiece => classed(F, "CONCAT", M::Unknown, M::Unknown, f::BINARY, 0),
        CpuiSubpiece => classed(F, "SUB", M::Unknown, M::Unknown, f::BINARY, 0),
        CpuiCast => plain("(cast)", f::UNARY | f::SPECIAL | f::NOCOLLAPSE, 0),
        CpuiPtradd => plain("+", f::TERNARY | f::NOCOLLAPSE, t::ARITHMETIC_OP),
        CpuiPtrsub => plain("->", f::BINARY | f::NOCOLLAPSE, t::ARITHMETIC_OP),
        CpuiSegmentop => plain("segmentop", f::SPECIAL | f::NOCOLLAPSE, 0),
        CpuiCpoolref => plain("cpoolref", f::SPECIAL | f::NOCOLLAPSE, 0),
        CpuiNew => plain("new", f::SPECIAL | f::CALL | f::NOCOLLAPSE, 0),
        CpuiInsert => classed(F, "INSERT", M::Unknown, M::Int, f::TERNARY, 0),
        CpuiZpull => classed(F, "ZPULL", M::Uint, M::Int, f::TERNARY, 0),
        CpuiSpull => classed(F, "SPULL", M::Int, M::Int, f::TERNARY, 0),
        CpuiPopcount => classed(F, "POPCOUNT", M::Int, M::Unknown, f::UNARY, 0),
        CpuiLzcount => classed(F, "LZCOUNT", M::Int, M::Unknown, f::UNARY, 0),
        DoNotUseMeIAmEnumElementZero | CpuiUnused1 | CpuiMax => return None,
    };
    Some(s)
}

impl TypeOp {
    /// Build the information object of `opc` (the constructor of its `TypeOp*` class), or `None` for
    /// an op-code with no such class (`CPUI_UNUSED1`, the blank op-code, `CPUI_MAX`).
    ///
    /// `types` supplies the near and far pointer sizes that `PIECE` and `SUBPIECE` keep; `floats`
    /// the float formats the `FLOAT_*` behaviors consult (C++: the `Translate`).
    pub fn new(
        opc: OpCode,
        types: &TypeFactory,
        floats: Option<Arc<FloatFormatSet>>,
    ) -> Option<TypeOp> {
        let s = spec(opc)?;
        let mut near_pointer_size = 0;
        let mut far_pointer_size = 0;
        if matches!(opc, OpCode::CpuiPiece | OpCode::CpuiSubpiece) {
            far_pointer_size = types.size_of_alt_pointer();
            if far_pointer_size != 0 {
                near_pointer_size = types.size_of_pointer();
            }
        }
        Some(TypeOp {
            opcode: opc,
            name: s.name.to_string(),
            class: s.class,
            metaout: s.metaout,
            metain: s.metain,
            opflags: s.opflags,
            addlflags: s.addlflags,
            behave: OpBehavior::for_opcode(opc, floats),
            near_pointer_size,
            far_pointer_size,
        })
    }

    /// The display symbol of the op-code (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The op-code (`getOpcode`).
    pub fn opcode(&self) -> OpCode {
        self.opcode
    }

    /// Which generic C++ base class this op-code derives from.
    pub fn class(&self) -> TypeOpClass {
        self.class
    }

    /// The p-code op properties common to the op-code (`getFlags`, `opflags`): the
    /// [`op_flags`](crate::decompiler::core::ir::pcode_op_flags) bits.
    pub fn flags(&self) -> u32 {
        self.opflags
    }

    /// The additional properties ([`typeop_flags`]).
    pub fn addl_flags(&self) -> u32 {
        self.addlflags
    }

    /// The behavior that emulates the op-code (`getBehavior`).
    pub fn behavior(&self) -> Option<&OpBehavior> {
        self.behave.as_ref()
    }

    /// The meta-type of the output, for the generic classes.
    pub fn metatype_out(&self) -> Metatype {
        self.metaout
    }

    /// The meta-type of the inputs, for the generic classes.
    pub fn metatype_in(&self) -> Metatype {
        self.metain
    }

    /// Emulate the unary op-code on an input value (`evaluateUnary`).
    pub fn evaluate_unary(&self, sizeout: i32, sizein: i32, in1: u64) -> EvalResult {
        self.behave_ref()?.evaluate_unary(sizeout, sizein, in1)
    }

    /// Emulate the binary op-code on two input values (`evaluateBinary`).
    pub fn evaluate_binary(&self, sizeout: i32, sizein: i32, in1: u64, in2: u64) -> EvalResult {
        self.behave_ref()?.evaluate_binary(sizeout, sizein, in1, in2)
    }

    /// Emulate the ternary op-code on three input values (`evaluateTernary`).
    pub fn evaluate_ternary(
        &self,
        sizeout: i32,
        sizein: i32,
        in1: u64,
        in2: u64,
        in3: u64,
    ) -> EvalResult {
        self.behave_ref()?.evaluate_ternary(sizeout, sizein, in1, in2, in3)
    }

    /// Reverse the binary op-code, recovering the input in `slot` from the output and the other
    /// input (`recoverInputBinary`).
    pub fn recover_input_binary(
        &self,
        slot: i32,
        sizeout: i32,
        out: u64,
        sizein: i32,
        input: u64,
    ) -> EvalResult {
        self.behave_ref()?.recover_input_binary(slot, sizeout, out, sizein, input)
    }

    /// Reverse the unary op-code, recovering its input from the output (`recoverInputUnary`).
    pub fn recover_input_unary(&self, sizeout: i32, out: u64, sizein: i32) -> EvalResult {
        self.behave_ref()?.recover_input_unary(sizeout, out, sizein)
    }

    fn behave_ref(&self) -> Result<&OpBehavior, EvaluationError> {
        self.behave
            .as_ref()
            .ok_or_else(|| EvaluationError(format!("No behavior for {}", self.name)))
    }

    /// Does the ordering of the inputs not affect the output (`isCommutative`)?
    pub fn is_commutative(&self) -> bool {
        self.opflags & f::COMMUTATIVE != 0
    }

    /// Does the operator inherit its signedness from its inputs (`inheritsSign`)?
    pub fn inherits_sign(&self) -> bool {
        self.addlflags & t::INHERITS_SIGN != 0
    }

    /// Does the operator inherit its signedness from only its first input
    /// (`inheritsSignFirstParamOnly`)?
    pub fn inherits_sign_first_param_only(&self) -> bool {
        self.addlflags & t::INHERITS_SIGN_ZERO != 0
    }

    /// Is the op-code a shift (`INT_LEFT`, `INT_RIGHT`, `INT_SRIGHT`) (`isShiftOp`)?
    pub fn is_shift_op(&self) -> bool {
        self.addlflags & t::SHIFT_OP != 0
    }

    /// Is the op-code `INT_ADD`, `INT_MULT`, `INT_DIV`, or another arithmetic op (`isArithmeticOp`)?
    pub fn is_arithmetic_op(&self) -> bool {
        self.addlflags & t::ARITHMETIC_OP != 0
    }

    /// Is the op-code `INT_AND`, `INT_OR`, `INT_XOR`, or another logical op (`isLogicalOp`)?
    pub fn is_logical_op(&self) -> bool {
        self.addlflags & t::LOGICAL_OP != 0
    }

    /// Is the op-code `FLOAT_ADD`, `FLOAT_MULT`, or another floating-point operation
    /// (`isFloatingPointOp`)?
    pub fn is_floating_point_op(&self) -> bool {
        self.addlflags & t::FLOATINGPOINT_OP != 0
    }

    /// Set the meta-type of the inputs (`setMetatypeIn`); does nothing for a plain op-code.
    pub fn set_metatype_in(&mut self, val: Metatype) {
        if self.class != TypeOpClass::Plain {
            self.metain = val;
        }
    }

    /// Set the meta-type of the output (`setMetatypeOut`); does nothing for a plain op-code.
    pub fn set_metatype_out(&mut self, val: Metatype) {
        if self.class != TypeOpClass::Plain {
            self.metaout = val;
        }
    }

    /// Set the display symbol (`setSymbol`).
    pub fn set_symbol(&mut self, nm: &str) {
        self.name = nm.to_string();
    }

    /// The floating-point operation that the sign-bit manipulation `op` is equivalent to
    /// (`floatSignManipulation`): `FLOAT_ABS` if the sign bit is zeroed out (`INT_AND` with the
    /// all-but-sign mask), `FLOAT_NEG` if it is flipped (`INT_XOR` with the sign bit); otherwise
    /// `CpuiMax`.
    pub fn float_sign_manipulation<C: TypeOpContext + ?Sized>(
        cx: &C,
        op: OpId,
    ) -> CoreResult<OpCode> {
        let opc = cx.op(op).code();
        if opc == OpCode::CpuiIntAnd {
            let cvn = cx.vn(cx.input(op, 1)?);
            if cvn.is_constant() {
                let mut val = calc_mask(cvn.size());
                val >>= 1;
                if val == cvn.offset() {
                    return Ok(OpCode::CpuiFloatAbs);
                }
            }
        } else if opc == OpCode::CpuiIntXor {
            let cvn = cx.vn(cx.input(op, 1)?);
            if cvn.is_constant() {
                let mut val = calc_mask(cvn.size());
                val ^= val >> 1;
                if val == cvn.offset() {
                    return Ok(OpCode::CpuiFloatNeg);
                }
            }
        }
        Ok(OpCode::CpuiMax)
    }
}

/// The op-code information of every op-code, indexed by [`OpCode::ordinal`]: the `vector<TypeOp *>`
/// that `Architecture::inst` holds.
#[derive(Clone, Debug)]
pub struct TypeOpTable {
    ops: Vec<Option<TypeOp>>,
}

impl TypeOpTable {
    /// Build the information of every op-code (`TypeOp::registerInstructions`).
    pub fn register_instructions(
        types: &TypeFactory,
        floats: Option<Arc<FloatFormatSet>>,
    ) -> TypeOpTable {
        let ops = (0..OpCode::CpuiMax.ordinal())
            .map(|i| {
                OpCode::from_ordinal(i).and_then(|opc| TypeOp::new(opc, types, floats.clone()))
            })
            .collect();
        TypeOpTable { ops }
    }

    /// The information of `opc`, or `None` for an op-code that has none.
    pub fn get(&self, opc: OpCode) -> Option<&TypeOp> {
        self.ops.get(opc.ordinal()).and_then(|o| o.as_ref())
    }

    /// Iterate the registered op-codes' information in op-code order.
    pub fn iter(&self) -> impl Iterator<Item = &TypeOp> {
        self.ops.iter().flatten()
    }

    fn get_mut(&mut self, opc: OpCode) -> &mut TypeOp {
        self.ops[opc.ordinal()].as_mut().expect("op-code is registered")
    }

    /// Change basic data-type info (signed vs unsigned) and operator names (`>>` vs `>>>`)
    /// depending on the language (`selectJavaOperators`): `val` is `true` for Java operators,
    /// `false` for C operators.
    pub fn select_java_operators(&mut self, val: bool) {
        use OpCode::*;
        let (zext_in, zext_out, other) = if val {
            (Metatype::Unknown, Metatype::Int, Metatype::Int)
        } else {
            (Metatype::Uint, Metatype::Uint, Metatype::Uint)
        };
        let zext = self.get_mut(CpuiIntZext);
        zext.set_metatype_in(zext_in);
        zext.set_metatype_out(zext_out);
        for opc in [CpuiIntNegate, CpuiIntXor, CpuiIntOr, CpuiIntAnd, CpuiIntRight] {
            let op = self.get_mut(opc);
            op.set_metatype_in(other);
            op.set_metatype_out(other);
        }
        self.get_mut(CpuiIntRight).set_symbol(if val { ">>>" } else { ">>" });
    }

    /// The minimal data-type of the output of `op` (`PcodeOp::outputTypeLocal`).
    ///
    /// # Errors
    /// The op has no output, or its op-code has no information.
    pub fn output_type_local<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
    ) -> CoreResult<TypeId> {
        self.of(cx, op)?.get_output_local(cx, op)
    }

    /// The minimal data-type of input `slot` of `op` (`PcodeOp::inputTypeLocal`).
    ///
    /// # Errors
    /// The slot is empty, or the op-code has no information.
    pub fn input_type_local<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        op: OpId,
        slot: usize,
    ) -> CoreResult<TypeId> {
        self.of(cx, op)?.get_input_local(cx, op, slot)
    }

    /// The information of the op-code of `op` (`PcodeOp::getOpcode`).
    ///
    /// # Errors
    /// The op has no op-code, or its op-code has no information.
    pub fn of<C: TypeOpContext + ?Sized>(&self, cx: &C, op: OpId) -> CoreResult<&TypeOp> {
        let opc = cx.op(op).code();
        self.get(opc)
            .ok_or_else(|| CoreError::low(format!("Op has no op-code information: {opc:?}")))
    }
}
