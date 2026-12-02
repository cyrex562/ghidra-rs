//! Bit-field access recovery (task B1, `bitfield.hh/.cc`): the transforms that turn shift/mask
//! expressions on a structure with bit-field members into explicit `INSERT`, `ZPULL` and `SPULL`
//! ops, and the six rules that drive and clean them up (`RuleBitFieldStore`, `RuleBitFieldOut`,
//! `RuleBitFieldLoad`, `RuleBitFieldIn`, `RulePullAbsorb`, `RuleInsertAbsorb`).
//!
//! See `docs/decompiler-shapes.md`, B1.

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

mod absorb;
mod insert;
mod pull;
mod rules;
mod state;
#[cfg(test)]
mod tests;

pub use absorb::{RuleInsertAbsorb, RulePullAbsorb};
pub use insert::BitFieldInsertTransform;
pub use pull::BitFieldPullTransform;
pub use rules::{RuleBitFieldIn, RuleBitFieldLoad, RuleBitFieldOut, RuleBitFieldStore};
pub use state::{BitFieldInfo, BitFieldNodeState, BitFieldTransform};

/// Register every rule of `bitfield.cc` under its C++ class name.
///
/// # Errors
/// A class is not in the universal action or is registered twice (see
/// [`ActionDatabase::register_rule`]).
pub fn register_bitfield(db: &mut ActionDatabase) -> Result<(), ActionDbError> {
    macro_rules! reg {
        ($($t:ident),* $(,)?) => {
            $(db.register_rule(stringify!($t), Box::new(|ctx| Box::new($t::new(ctx.group))))?;)*
        };
    }
    reg!(RuleBitFieldStore, RuleBitFieldOut, RuleBitFieldLoad, RuleBitFieldIn, RulePullAbsorb, RuleInsertAbsorb);
    Ok(())
}
