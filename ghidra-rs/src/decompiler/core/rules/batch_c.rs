//! Rules, batch c (task D19c): the `Rule*` classes of `ruleaction.cc` from `RuleEqual2Zero` up to
//! (not including) `RuleSignDiv2`, with the `AddTreeState` class that `RulePtrArith` drives.
//!
//! Every rule is a plain struct over a [`RuleBase`](crate::decompiler::core::action::RuleBase)
//! that implements [`Rule`](crate::decompiler::core::action::Rule); [`register_batch_c`] binds
//! each constructor to its C++ class name in the [`ActionDatabase`]. See
//! `docs/decompiler-shapes.md`, D19c.

use crate::decompiler::core::action::{ActionDatabase, ActionDbError};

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

mod add_tree;
mod cleanup_rules;
mod compare_rules;
mod div_rules;
mod piece_struct;
mod ptr_rules;
pub(crate) mod support;
#[cfg(test)]
mod tests;

pub use cleanup_rules::*;
pub use compare_rules::*;
pub use div_rules::*;
pub use piece_struct::*;
pub use ptr_rules::*;

// The readers shared with batch b (C++ `op->getIn(i)`, `vn->getDef()`, ...).
#[allow(unused_imports)]
use super::batch_b::{code, def_of, inp, is_const, is_free, off_of, outp, po, readers, shl, shr, size_of, vn};

/// Register every rule of batch c under its C++ class name.
///
/// # Errors
/// A class is not in the universal action or is registered twice (see
/// [`ActionDatabase::register_rule`]).
pub fn register_batch_c(db: &mut ActionDatabase) -> Result<(), ActionDbError> {
    macro_rules! reg {
        ($($t:ident),* $(,)?) => {
            $(db.register_rule(stringify!($t), Box::new(|ctx| Box::new($t::new(ctx.group))))?;)*
        };
    }
    reg!(
        RuleEqual2Zero,
        RuleEqual2Constant,
        RulePtrArith,
        RuleStructOffset0,
        RulePushPtr,
        RulePtraddUndo,
        RulePtrsubUndo,
        RuleMultNegOne,
        RuleAddUnsigned,
        Rule2Comp2Sub,
        RuleSubRight,
        RulePtrsubCharConstant,
        RuleExtensionPush,
        RulePieceStructure,
        RuleAndStructure,
        RuleSubNormal,
        RulePositiveDiv,
        RuleDivTermAdd,
        RuleDivTermAdd2,
        RuleDivOpt,
    );
    Ok(())
}
