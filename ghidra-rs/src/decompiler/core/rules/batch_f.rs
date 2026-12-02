//! Rules, batch f (task D18c): the rules of `ruleaction.cc` that were left out of the earlier
//! batches because they read the state of heritage (`RuleEarlyRemoval`, `RuleSelectCse`,
//! `RuleIndirectCollapse`). See `docs/decompiler-shapes.md`, D18c.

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
    /// Remove an `INDIRECT` if its blocking `PcodeOp` is dead (`RuleIndirectCollapse`).
    RuleIndirectCollapse,
    "indirectcollapse"
);

impl Rule for RuleIndirectCollapse {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIndirect]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let iopvn = inp(d, op, 1)?;
        if env.arch.spaces().space(vn(d, iopvn).space()).space_type() != SpaceType::Iop {
            return Ok(0);
        }
        let indop = op_from_iop_offset(vn(d, iopvn).offset());
        let out = outp(d, op)?;
        // Is the indirect effect gone?
        if !po(d, indop).is_dead() {
            if code(d, indop) == OpCode::CpuiCopy {
                // STORE resolved to a COPY
                let vn1 = outp(d, indop)?;
                let res = vn(d, vn1).characterize_overlap(vn(d, out));
                if res > 0 {
                    // Copy has an effect of some sort
                    if res == 2 {
                        // vn1 and vn2 are the same storage: convert INDIRECT to COPY
                        d.op_uninsert(op)?;
                        d.op_set_input(env, op, vn1, 0)?;
                        d.op_remove_input(&env.view(), op, 1);
                        d.op_set_opcode(op, OpCode::CpuiCopy);
                        d.op_insert_after(op, indop)?;
                        return Ok(1);
                    }
                    if vn(d, vn1).contains(vn(d, out), env.arch.spaces()) == 0 {
                        // INDIRECT output is properly contained in COPY output: make it a SUBPIECE
                        let (a, b) = (vn(d, vn1), vn(d, out));
                        let trunc = if env.arch.spaces().space(a.space()).is_big_endian() {
                            a.offset()
                                .wrapping_add(a.size() as u64)
                                .wrapping_sub(b.offset().wrapping_add(b.size() as u64))
                        } else {
                            b.offset().wrapping_sub(a.offset())
                        };
                        d.op_uninsert(op)?;
                        d.op_set_input(env, op, vn1, 0)?;
                        let c = d.new_constant(env, 4, trunc)?;
                        d.op_set_input(env, op, c, 1)?;
                        d.op_set_opcode(op, OpCode::CpuiSubpiece);
                        d.op_insert_after(op, indop)?;
                        return Ok(1);
                    }
                    let at = po(d, indop).addr();
                    d.warning("Ignoring partial resolution of indirect", at);
                    return Ok(0); // Partial overlap, not sure what to do
                }
            } else if vn(d, out).has_no_local_alias() {
                if po(d, op).is_indirect_creation() || po(d, op).no_indirect_collapse() {
                    return Ok(0);
                }
            } else if po(d, indop).uses_spacebase_ptr() {
                if code(d, indop) == OpCode::CpuiStore {
                    match d.store_guard(indop) {
                        Some(guard) => {
                            if guard.is_guarded(&vn(d, out).addr()) {
                                return Ok(0);
                            }
                        }
                        // A marked STORE that is not guarded should eventually get converted to a
                        // COPY so we keep the INDIRECT until that happens
                        None => return Ok(0),
                    }
                }
            } else {
                return Ok(0);
            }
        }
        let inv = inp(d, op, 0)?;
        d.total_replace(env, out, inv)?;
        d.op_destroy(&env.view(), op)?; // Get rid of the INDIRECT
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
    reg!(RuleEarlyRemoval, RuleSelectCse, RuleIndirectCollapse);
    Ok(())
}
