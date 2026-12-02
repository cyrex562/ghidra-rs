//! Double precision recovery (task S1): `SplitVarnode`, the forms that recognise a double
//! precision operation done in pieces, and the rules `RuleDoubleIn`, `RuleDoubleOut`,
//! `RuleDoubleLoad` and `RuleDoubleStore` of `double.cc`. See `docs/decompiler-shapes.md`, S1.

use crate::decompiler::core::action::{ActionDatabase, ActionDbError};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::ir::{OpId, VarnodeId};

use super::batch_b::{code, def_of, inp, is_const, outp, po, vn};
pub(crate) use super::batch_d::is_float_op;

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

mod arith_forms;
mod compare_forms;
mod flow_forms;
mod rules;
mod split_varnode;
#[cfg(test)]
mod tests;

pub use arith_forms::{AddForm, LogicalForm, MultForm, ShiftForm, SubForm};
pub use compare_forms::{Equal1Form, Equal2Form, Equal3Form, LessConstForm, LessThreeWay};
pub use flow_forms::{CopyForceForm, IndirectForm, PhiForm};
pub use rules::{RuleDoubleIn, RuleDoubleLoad, RuleDoubleOut, RuleDoubleStore};
pub use split_varnode::SplitVarnode;

/// The first input slot of `op` holding `v` (`getSlot`); an op that does not read it is an error.
pub(super) fn slot_of(d: &Funcdata, op: OpId, v: VarnodeId) -> CoreResult<usize> {
    po(d, op).get_slot(v).ok_or_else(|| CoreError::low("Varnode is not an input of the op"))
}

/// Register the four rules of `double.cc` under their C++ class names. The groups and the order
/// come from the universal action.
///
/// # Errors
/// A class is not in the universal action or is registered twice (see
/// [`ActionDatabase::register_rule`]).
pub fn register_double(db: &mut ActionDatabase) -> Result<(), ActionDbError> {
    macro_rules! reg {
        ($($t:ident),* $(,)?) => {
            $(db.register_rule(stringify!($t), Box::new(|ctx| Box::new($t::new(ctx.group))))?;)*
        };
    }
    reg!(RuleDoubleIn, RuleDoubleOut, RuleDoubleLoad, RuleDoubleStore);
    Ok(())
}
