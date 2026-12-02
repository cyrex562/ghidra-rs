//! Rules, batch g (task R2): the rules of `condexe.cc` and `constseq.cc` that the earlier batches
//! left out: `RuleOrPredicate`, `RuleStringCopy` and `RuleStringStore` (with the sequence classes
//! `ArraySequence`, `StringSequence` and `HeapSequence` they drive).
//!
//! Left out: `RuleTransformCpool`, because the architecture has no constant pool yet. See
//! `docs/decompiler-shapes.md`, R2.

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

mod const_seq;
mod or_predicate;
#[cfg(test)]
mod tests;

pub use const_seq::*;
pub use or_predicate::*;

/// Register every rule of batch g under its C++ class name.
///
/// # Errors
/// A class is not in the universal action or is registered twice (see
/// [`ActionDatabase::register_rule`]).
pub fn register_batch_g(db: &mut ActionDatabase) -> Result<(), ActionDbError> {
    macro_rules! reg {
        ($($t:ident),* $(,)?) => {
            $(db.register_rule(stringify!($t), Box::new(|ctx| Box::new($t::new(ctx.group))))?;)*
        };
    }
    reg!(RuleOrPredicate, RuleStringCopy, RuleStringStore);
    Ok(())
}
