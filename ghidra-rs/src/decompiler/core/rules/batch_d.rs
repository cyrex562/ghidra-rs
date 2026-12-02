//! Rules, batch d (task D19d): the `Rule*` classes of `ruleaction.cc` from `RuleSignDiv2` to the
//! end of the file.
//!
//! Every rule is a plain struct over a [`RuleBase`](crate::decompiler::core::action::RuleBase)
//! that implements [`Rule`](crate::decompiler::core::action::Rule); [`register_batch_d`] binds each
//! constructor to its C++ class name in the [`ActionDatabase`]. The `RuleSubvar*`, `RuleSplit*` and
//! `RuleSubfloatConvert` classes are not in `ruleaction.cc` (they belong to `subflow.cc`, task D20).
//! See `docs/decompiler-shapes.md`, D19d.

use crate::decompiler::core::action::{ActionDatabase, ActionDbError};
use crate::decompiler::opcodes::op_code::OpCode;

#[allow(unused_imports)]
use super::batch_b::{code, def_of, inp, is_const, is_free, off_of, outp, po, readers, shl, shr, size_of, vn};

/// Declare a rule struct, its constructor (group, C++ rule name) and its `Debug`.
macro_rules! rule_struct {
    ($(#[$doc:meta])* $name:ident, $rname:literal) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name {
            base: crate::decompiler::core::action::RuleBase,
        }

        impl $name {
            /// Construct the rule in the given group (`Rule(g, 0, name)`).
            pub fn new(group: &str) -> Self {
                $name { base: crate::decompiler::core::action::RuleBase::new(group, 0, $rname) }
            }
        }
    };
}

/// The two accessors every `Rule` implementation repeats.
macro_rules! rule_base {
    () => {
        fn base(&self) -> &crate::decompiler::core::action::RuleBase {
            &self.base
        }

        fn base_mut(&mut self) -> &mut crate::decompiler::core::action::RuleBase {
            &mut self.base
        }
    };
}

mod bool_rules;
mod div_rules;
mod float_rules;
mod pointer_rules;
#[cfg(test)]
pub(crate) mod tests;

pub use bool_rules::*;
pub use div_rules::*;
pub use float_rules::*;
pub use pointer_rules::*;

/// Is `opc` one of the floating-point op-codes (`TypeOp::isFloatingPointOp`)?
pub(crate) fn is_float_op(opc: OpCode) -> bool {
    matches!(
        opc,
        OpCode::CpuiFloatEqual
            | OpCode::CpuiFloatNotequal
            | OpCode::CpuiFloatLess
            | OpCode::CpuiFloatLessequal
            | OpCode::CpuiFloatNan
            | OpCode::CpuiFloatAdd
            | OpCode::CpuiFloatDiv
            | OpCode::CpuiFloatMult
            | OpCode::CpuiFloatSub
            | OpCode::CpuiFloatNeg
            | OpCode::CpuiFloatAbs
            | OpCode::CpuiFloatSqrt
            | OpCode::CpuiFloatInt2float
            | OpCode::CpuiFloatFloat2float
            | OpCode::CpuiFloatTrunc
            | OpCode::CpuiFloatCeil
            | OpCode::CpuiFloatFloor
            | OpCode::CpuiFloatRound
    )
}

/// Register every rule of batch d under its C++ class name.
///
/// # Errors
/// A class is not in the universal action or is registered twice (see
/// [`ActionDatabase::register_rule`]).
pub fn register_batch_d(db: &mut ActionDatabase) -> Result<(), ActionDbError> {
    macro_rules! reg {
        ($($t:ident),* $(,)?) => {
            $(db.register_rule(stringify!($t), Box::new(|ctx| Box::new($t::new(ctx.group))))?;)*
        };
    }
    reg!(
        RuleSignDiv2,
        RuleDivChain,
        RuleSignForm,
        RuleSignForm2,
        RuleSignNearMult,
        RuleModOpt,
        RuleSignMod2nOpt,
        RuleSignMod2Opt,
        RuleSignMod2nOpt2,
        RuleSegment,
        RuleNegateNegate,
        RuleConditionalMove,
        RuleFloatCast,
        RuleIgnoreNan,
        RuleUnsigned2Float,
        RuleInt2FloatCollapse,
        RuleFuncPtrEncoding,
        RuleThreeWayCompare,
        RulePopcountBoolXor,
        RulePiecePathology,
        RuleXorSwap,
        RuleLzcountShiftBool,
        RuleFloatSign,
        RuleFloatSignCleanup,
        RuleOrCompare,
        RuleExpandLoad,
    );
    // RulePtrFlow reads whether the default data space is truncated when it is built.
    db.register_rule(
        "RulePtrFlow",
        Box::new(|ctx| Box::new(RulePtrFlow::new(ctx.group, ctx.facts.default_data_space_truncated))),
    )?;
    Ok(())
}
