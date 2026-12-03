//! Rules, batch f (task D18c): the rules of `ruleaction.cc` that were left out of the earlier
//! batches because they read the state of heritage (`RuleEarlyRemoval`, `RuleSelectCse`,
//! `RuleAliasUpdate`, which replaces the older `RuleIndirectCollapse`). See
//! `docs/decompiler-shapes.md`, D18c and U1b.

use crate::decompiler::core::action::{ActionDatabase, ActionDbError, Rule};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{op_from_iop_offset, OpId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

use super::batch_b::{code, inp, outp, po, vn};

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

#[cfg(test)]
mod tests;

rule_struct!(
    /// Get rid of unused `PcodeOp`s where we can guarantee the output is unused
    /// (`RuleEarlyRemoval`). The rule applies to every op-code.
    RuleEarlyRemoval,
    "earlyremoval"
);

impl Rule for RuleEarlyRemoval {
    rule_base!();

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let o = po(d, op);
        if o.is_call() || o.is_indirect_source() {
            return Ok(0); // Functions automatically consumed
        }
        let Some(out) = o.output() else { return Ok(0) };
        let v = vn(d, out);
        if !v.has_no_descend() || v.is_auto_live() {
            return Ok(0);
        }
        let spc = v.space();
        if env.arch.spaces().space(spc).does_deadcode() && !d.dead_removal_allowed_seen(spc) {
            return Ok(0);
        }
        d.op_destroy(&env.view(), op)?; // Get rid of unused op
        Ok(1)
    }
}

rule_struct!(
    /// Look for common sub-expressions built out of a restricted set of ops (`RuleSelectCse`):
    /// `SUBPIECE`, and `INT_SRIGHT` for the corrections of division optimization.
    RuleSelectCse,
    "selectcse"
);

impl Rule for RuleSelectCse {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece, OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let v = inp(d, op, 0)?;
        let opc = code(d, op);
        let mut list: Vec<(u32, OpId)> = Vec::new();
        for &other in vn(d, v).descend() {
            if code(d, other) != opc {
                continue;
            }
            let hash = po(d, other).get_cse_hash(&d.graph.ir.vbank);
            if hash == 0 {
                continue;
            }
            list.push((hash, other));
        }
        if list.len() <= 1 {
            return Ok(0);
        }
        let mut vlist = Vec::new();
        d.cse_eliminate_list_heritaged(env, &mut list, &mut vlist)?;
        Ok(i32::from(!vlist.is_empty()))
    }
}

rule_struct!(
    /// Collapse `INDIRECT`s when there is no longer a possible alias of its output
    /// (`RuleAliasUpdate`), the released replacement of `RuleIndirectCollapse`.
    ///
    /// It applies to the ops that cause indirect effects (`STORE`, `CALL`, `CALLIND`, `CALLOTHER`)
    /// and only to those whose alias information changed (heritage guarded a `STORE`, or the
    /// symbols changed what a varnode can alias): [`Funcdata::op_collapse_indirects_for_alias`]
    /// then revisits the `INDIRECT`s before the op.
    RuleAliasUpdate,
    "aliasupdate"
);

impl Rule for RuleAliasUpdate {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiStore, OpCode::CpuiCall, OpCode::CpuiCallind, OpCode::CpuiCallother]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if !po(d, op).has_alias_update() {
            return Ok(0);
        }
        d.op_collapse_indirects_for_alias(env, op)?;
        Ok(1)
    }
}

/// Register every rule of batch f under its C++ class name.
///
/// # Errors
/// A class is not in the universal action or is registered twice (see
/// [`ActionDatabase::register_rule`]).
pub fn register_batch_f(db: &mut ActionDatabase) -> Result<(), ActionDbError> {
    macro_rules! reg {
        ($($t:ident),* $(,)?) => {
            $(db.register_rule(stringify!($t), Box::new(|ctx| Box::new($t::new(ctx.group))))?;)*
        };
    }
    reg!(RuleEarlyRemoval, RuleSelectCse, RuleAliasUpdate);
    Ok(())
}
