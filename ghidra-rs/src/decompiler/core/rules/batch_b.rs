//! Rules, batch b (task D19b): the `Rule*` classes of `ruleaction.cc` from `RuleBooleanDedup` up to
//! (not including) `RuleEqual2Zero`.
//!
//! Every rule is a plain struct over a [`RuleBase`](crate::decompiler::core::action::RuleBase) that
//! implements [`Rule`](crate::decompiler::core::action::Rule); [`register_batch_b`] binds each
//! constructor to its C++ class name in the [`ActionDatabase`]. Left out, because what they need is
//! not ported yet: `RuleIndirectCollapse` (store guards of heritage), `RuleSwitchSingle` (jump
//! tables) and `RuleTransformCpool` (the constant pool). See `docs/decompiler-shapes.md`, D19b.

use crate::decompiler::core::action::{ActionDatabase, ActionDbError};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, PcodeOp, Varnode, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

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

mod arith_rules;
mod bool_rules;
mod compare_rules;
mod memory_rules;
mod piece_rules;
mod support;
#[cfg(test)]
mod tests;

pub use arith_rules::*;
pub use bool_rules::*;
pub use compare_rules::*;
pub use memory_rules::*;
pub use piece_rules::*;

// ---- small readers shared by the rules (C++ `op->getIn(i)`, `vn->getDef()`, ...) ----------------------

/// The varnode in input `slot` of `op` (`getIn`); a cleared slot is an error.
pub(super) fn inp(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Rule applied to an op with a missing input"))
}

/// The output of `op` (`getOut`); a missing output is an error.
pub(super) fn outp(d: &Funcdata, op: OpId) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Rule applied to an op with no output"))
}

/// The varnode `v`.
pub(super) fn vn(d: &Funcdata, v: VarnodeId) -> &Varnode {
    &d.graph.ir.vbank[v]
}

/// The op `op`.
pub(super) fn po(d: &Funcdata, op: OpId) -> &PcodeOp {
    &d.graph.ir.obank[op]
}

/// The op-code of `op` (`code`).
pub(super) fn code(d: &Funcdata, op: OpId) -> OpCode {
    d.graph.ir.obank[op].code()
}

/// The defining op of a written varnode (`getDef`, `None` if the varnode is not written).
pub(super) fn def_of(d: &Funcdata, v: VarnodeId) -> Option<OpId> {
    let x = &d.graph.ir.vbank[v];
    if x.is_written() {
        x.def()
    } else {
        None
    }
}

/// The ops reading `v`, copied so that the function may be edited while walking them.
pub(super) fn readers(d: &Funcdata, v: VarnodeId) -> Vec<OpId> {
    d.graph.ir.vbank[v].descend().to_vec()
}

/// The size of the varnode `v`.
pub(super) fn size_of(d: &Funcdata, v: VarnodeId) -> i32 {
    d.graph.ir.vbank[v].size()
}

/// The constant value of the varnode `v` (`getOffset`).
pub(super) fn off_of(d: &Funcdata, v: VarnodeId) -> u64 {
    d.graph.ir.vbank[v].offset()
}

/// Is the varnode `v` a constant (`isConstant`)?
pub(super) fn is_const(d: &Funcdata, v: VarnodeId) -> bool {
    d.graph.ir.vbank[v].is_constant()
}

/// Is the varnode `v` free (`isFree`)?
pub(super) fn is_free(d: &Funcdata, v: VarnodeId) -> bool {
    d.graph.ir.vbank[v].is_free()
}

/// `v->isBooleanValue(data.isTypeRecoveryOn())`.
pub(super) fn is_bool_value(d: &Funcdata, env: &FuncEnvMut<'_, '_>, v: VarnodeId) -> bool {
    Varnode::is_boolean_value(v, d.is_type_recovery_on(), &d.graph.ir.vbank, &d.graph.view(), &*env.types)
}

/// `a >> sa` where C++ would be undefined for a shift count outside `0..64`.
pub(super) fn shr(a: u64, sa: i64) -> u64 {
    u32::try_from(sa).ok().and_then(|s| a.checked_shr(s)).unwrap_or(0)
}

/// `a << sa` where C++ would be undefined for a shift count outside `0..64`.
pub(super) fn shl(a: u64, sa: i64) -> u64 {
    u32::try_from(sa).ok().and_then(|s| a.checked_shl(s)).unwrap_or(0)
}

/// Register every rule of batch b under its C++ class name.
///
/// # Errors
/// A class is not in the universal action or is registered twice (see
/// [`ActionDatabase::register_rule`]).
pub fn register_batch_b(db: &mut ActionDatabase) -> Result<(), ActionDbError> {
    macro_rules! reg {
        ($($t:ident),* $(,)?) => {
            $(db.register_rule(stringify!($t), Box::new(|ctx| Box::new($t::new(ctx.group))))?;)*
        };
    }
    reg!(
        RuleBooleanDedup,
        RuleBooleanNegate,
        RuleBoolZext,
        RuleLogic2Bool,
        RuleMultiCollapse,
        RuleSborrow,
        RuleScarry,
        RuleTrivialShift,
        RuleSignShift,
        RuleTestSign,
        RuleIdentityEl,
        RuleShift2Mult,
        RuleShiftPiece,
        RuleCollapseConstants,
        RulePropagateCopy,
        Rule2Comp2Mult,
        RuleCarryElim,
        RuleSub2Add,
        RuleXorCollapse,
        RuleAddMultCollapse,
        RuleLoadVarnode,
        RuleStoreVarnode,
        RuleSubExtComm,
        RuleSubCommute,
        RuleConcatCommute,
        RuleConcatZext,
        RuleZextCommute,
        RuleZextShiftZext,
        RuleShiftAnd,
        RuleConcatZero,
        RuleConcatLeftShift,
        RuleSubZext,
        RuleSubCancel,
        RuleShiftSub,
        RuleHumptyDumpty,
        RuleDumptyHump,
        RuleHumptyOr,
        RuleCondNegate,
        RuleBoolNegate,
        RuleLess2Zero,
        RuleLessEqual2Zero,
        RuleSLess2Zero,
    );
    Ok(())
}
