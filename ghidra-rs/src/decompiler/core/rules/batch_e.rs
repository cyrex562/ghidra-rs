//! Rules, batch e (task D19e): the twelve `Rule*` classes of `subflow.cc`.
//!
//! They are thin: each decides from the local op pattern whether a transform is worth trying and
//! then hands the work to the flows of [`subflow`](crate::decompiler::core::subflow)
//! (`SubvariableFlow`, `SplitFlow`, `SubfloatFlow`, `SplitDatatype`). [`register_batch_e`] binds
//! each constructor to its C++ class name. See `docs/decompiler-shapes.md`, D19e.

use crate::decompiler::core::action::{ActionDatabase, ActionDbError};

/// Declare a stateless rule struct, its constructor (group; the C++ rule name) and its `Debug`.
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

mod split_rules;
mod subvar_rules;
mod support;
#[cfg(test)]
mod tests;

pub use split_rules::*;
pub use subvar_rules::*;

/// Register every rule of batch e under its C++ class name.
///
/// # Errors
/// A class is not in the universal action or is registered twice (see
/// [`ActionDatabase::register_rule`]).
pub fn register_batch_e(db: &mut ActionDatabase) -> Result<(), ActionDbError> {
    macro_rules! reg {
        ($($t:ident),* $(,)?) => {
            $(db.register_rule(stringify!($t), Box::new(|ctx| Box::new($t::new(ctx.group))))?;)*
        };
    }
    reg!(
        RuleSubvarAnd,
        RuleSubvarSubpiece,
        RuleSubvarCompZero,
        RuleSubvarShift,
        RuleSubvarZext,
        RuleSubvarSext,
        RuleSplitFlow,
        RuleSplitCopy,
        RuleSplitLoad,
        RuleSplitStore,
        RuleDumptyHumpLate,
        RuleSubfloatConvert,
    );
    Ok(())
}
