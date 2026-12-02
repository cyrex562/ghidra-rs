//! Rules, batch a: the rule classes of `ruleaction.cc` from the top of the file up to (not
//! including) `RuleBooleanDedup` (task D19a). See `docs/decompiler-shapes.md`, section D19a, for
//! the conventions and for the two classes of the range that wait for `Heritage`
//! (`RuleEarlyRemoval`, `RuleSelectCse`).
//!
//! | module | rules |
//! |---|---|
//! | [`terms`] | `RuleCollectTerms`, `RuleTermOrder`, `RuleEquality` |
//! | [`bitops`] | `RuleOrMask`, `RuleAndMask`, `RuleOrConsume`, `RuleOrCollapse`, `RuleAndOrLump`, `RuleNegateIdentity`, `RuleHighOrderAnd`, `RuleAndDistribute`, `RuleAndCommute`, `RuleAndPiece`, `RuleAndZext`, `RuleAndCompare`, `RuleBitUndistribute`, `RuleNotDistribute` |
//! | [`shifts`] | `RuleShiftBitops`, `RuleRightShiftAnd`, `RuleDoubleShift`, `RuleDoubleArithShift`, `RuleConcatShift`, `RuleLeftRight`, `RuleShiftCompare` |
//! | [`compare`] | `RuleBxor2NotEqual`, `RuleIntLessEqual`, `RuleLessOne`, `RuleRangeMeld`, `RuleFloatRange`, `RuleLessEqual`, `RuleLessNotEqual`, `RuleTrivialArith`, `RuleTrivialBool`, `RuleZextEliminate`, `RuleSlessToLess`, `RuleZextSless`, `RuleBooleanUndistribute` |
//! | [`pieces`] | `RulePiece2Zext`, `RulePiece2Sext`, `RuleDoubleSub`, `RulePullsubMulti`, `RulePullsubIndirect`, `RulePushMulti` |

/// Declare a rule struct that carries only the shared [`RuleBase`](crate::decompiler::core::action::RuleBase):
/// `simple_rule! { /** doc */ RuleName, "c++ name string" }`.
macro_rules! simple_rule {
    ($(#[$m:meta])* $name:ident, $rulename:literal) => {
        $(#[$m])*
        pub struct $name {
            base: RuleBase,
        }

        impl $name {
            /// Construct the rule in the given group.
            pub fn new(group: &str) -> Self {
                $name { base: RuleBase::new(group, 0, $rulename) }
            }
        }
    };
}

/// The `base`/`base_mut` accessors of a [`Rule`](crate::decompiler::core::action::Rule) impl.
macro_rules! rule_base {
    () => {
        fn base(&self) -> &RuleBase {
            &self.base
        }

        fn base_mut(&mut self) -> &mut RuleBase {
            &mut self.base
        }
    };
}

mod bitops;
mod compare;
mod pieces;
mod shifts;
mod terms;
mod util;

#[cfg(test)]
mod tests;

use crate::decompiler::core::action::{ActionDatabase, ActionDbError};

pub use bitops::{
    RuleAndCommute, RuleAndCompare, RuleAndDistribute, RuleAndMask, RuleAndOrLump, RuleAndPiece, RuleAndZext,
    RuleBitUndistribute, RuleHighOrderAnd, RuleNegateIdentity, RuleNotDistribute, RuleOrCollapse, RuleOrConsume,
    RuleOrMask,
};
pub use compare::{
    RuleBooleanUndistribute, RuleBxor2NotEqual, RuleFloatRange, RuleIntLessEqual, RuleLessEqual, RuleLessNotEqual,
    RuleLessOne, RuleRangeMeld, RuleSlessToLess, RuleTrivialArith, RuleTrivialBool, RuleZextEliminate, RuleZextSless,
};
pub use pieces::{RuleDoubleSub, RulePiece2Sext, RulePiece2Zext, RulePullsubIndirect, RulePullsubMulti, RulePushMulti};
pub use shifts::{
    RuleConcatShift, RuleDoubleArithShift, RuleDoubleShift, RuleLeftRight, RuleRightShiftAnd, RuleShiftBitops,
    RuleShiftCompare,
};
pub use terms::{RuleCollectTerms, RuleEquality, RuleTermOrder};

/// Register the constructor of `$cls` under its C++ class name.
macro_rules! register {
    ($db:expr, $($cls:ident),+ $(,)?) => {
        $( $db.register_rule(stringify!($cls), Box::new(|ctx| Box::new($cls::new(ctx.group))))?; )+
    };
}

/// Register every rule class of this batch with `db`, under its C++ class name, so that the
/// universal action can instantiate it. `RuleEquality` is not a member of the universal action and
/// is not registered.
///
/// # Errors
/// A class is already registered ([`ActionDbError::DuplicateClass`]) or is not in the universal
/// action.
pub fn register_batch_a(db: &mut ActionDatabase) -> Result<(), ActionDbError> {
    register!(
        db,
        RuleCollectTerms,
        RuleTermOrder,
        RulePiece2Zext,
        RulePiece2Sext,
        RuleBxor2NotEqual,
        RuleOrMask,
        RuleAndMask,
        RuleOrConsume,
        RuleOrCollapse,
        RuleAndOrLump,
        RuleNegateIdentity,
        RuleShiftBitops,
        RuleRightShiftAnd,
        RuleIntLessEqual,
        RulePullsubMulti,
        RulePullsubIndirect,
        RulePushMulti,
        RuleNotDistribute,
        RuleHighOrderAnd,
        RuleAndDistribute,
        RuleLessOne,
        RuleRangeMeld,
        RuleFloatRange,
        RuleAndCommute,
        RuleAndPiece,
        RuleAndZext,
        RuleAndCompare,
        RuleDoubleSub,
        RuleDoubleShift,
        RuleDoubleArithShift,
        RuleConcatShift,
        RuleLeftRight,
        RuleShiftCompare,
        RuleLessEqual,
        RuleLessNotEqual,
        RuleTrivialArith,
        RuleTrivialBool,
        RuleZextEliminate,
        RuleSlessToLess,
        RuleZextSless,
        RuleBitUndistribute,
        RuleBooleanUndistribute,
    );
    Ok(())
}
