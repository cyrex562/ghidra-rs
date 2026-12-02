//! `RuleSplitFlow`, `RuleSplitCopy`, `RuleSplitLoad`, `RuleSplitStore`, `RuleDumptyHumpLate` and
//! `RuleSubfloatConvert`: splitting of concatenated values and composite data-types, the late
//! removal of `SUBPIECE` of `PIECE`, and lowering of floating-point precision.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::arch::{SPLIT_ARRAY, SPLIT_STRUCT};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, UnionContext, VarnodeId};
use crate::decompiler::core::subflow::{SplitDatatype, SplitFlow, SubfloatFlow};
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::support::{def_of, inp, metatype, outp, vn};

rule_struct!(
    /// Split a varnode that is a `PIECE` of two values (possibly through `INDIRECT` or
    /// `MULTIEQUAL`) when only the most significant part is extracted with a `SUBPIECE`.
    RuleSplitFlow,
    "splitflow"
);

impl Rule for RuleSplitFlow {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let lo_size = vn(d, inp(d, op, 1)?).offset() as i32;
        if lo_size == 0 {
            return Ok(0); // Make sure SUBPIECE doesn't take least significant part
        }
        let x = inp(d, op, 0)?;
        let xv = vn(d, x);
        if !xv.is_written() {
            return Ok(0);
        }
        if xv.is_precis_lo() || xv.is_precis_hi() {
            return Ok(0);
        }
        if vn(d, outp(d, op)?).size() + lo_size != xv.size() {
            return Ok(0); // Make sure SUBPIECE is taking most significant part
        }
        let Some(first) = def_of(d, x) else { return Ok(0) };
        let mut multi_op = first;
        let mut concat_op: Option<OpId> = None;
        while d.graph.ir.obank[multi_op].code() == OpCode::CpuiIndirect {
            // PIECE may come through INDIRECT
            let tmpvn = inp(d, multi_op, 0)?;
            let Some(next) = def_of(d, tmpvn) else { return Ok(0) };
            multi_op = next;
        }
        match d.graph.ir.obank[multi_op].code() {
            OpCode::CpuiPiece => {
                if first != multi_op {
                    concat_op = Some(multi_op);
                }
            }
            OpCode::CpuiMultiequal => {
                // Otherwise PIECE comes through MULTIEQUAL
                for i in 0..d.graph.ir.obank[multi_op].num_input() {
                    let invn = inp(d, multi_op, i)?;
                    let Some(tmp_op) = def_of(d, invn) else { continue };
                    if d.graph.ir.obank[tmp_op].code() == OpCode::CpuiPiece {
                        concat_op = Some(tmp_op);
                        break;
                    }
                }
            }
            _ => {}
        }
        let Some(concat_op) = concat_op else { return Ok(0) }; // Didn't find the concatenate
        if vn(d, inp(d, concat_op, 1)?).size() != lo_size {
            return Ok(0);
        }
        let mut flow = {
            let view = env.view();
            let mut flow = SplitFlow::new(d, &view, x, lo_size)?;
            if !flow.do_trace(d, &view)? {
                return Ok(0);
            }
            flow
        };
        flow.apply(d, env)?;
        Ok(1)
    }
}

/// The `PIECE` stacks a [`SplitDatatype`] built have to be told to the function's `Merge`
/// (`Merge::registerProtoPartialRoot`). `Merge` is not ported, so the three splitting rules keep
/// the roots of the splits they performed, for whoever owns `Merge` to take with
/// `take_proto_partial_roots` (see `docs/decompiler-shapes.md`, D19e).
fn collect_roots(pending: &mut Vec<VarnodeId>, splitter: &mut SplitDatatype) {
    pending.extend(splitter.take_proto_partial_roots());
}

/// A new splitter configured from the architecture (`SplitDatatype(Funcdata &)`).
fn new_splitter(env: &FuncEnvMut<'_, '_>) -> SplitDatatype {
    let config = env.arch.split_datatype_config();
    SplitDatatype::new(config & SPLIT_STRUCT != 0, config & SPLIT_ARRAY != 0)
}

/// Is `meta` a composite (or the partial view of one) that the splitting rules deal with?
fn is_splittable(meta: Metatype) -> bool {
    matches!(meta, Metatype::Struct | Metatype::Array | Metatype::PartialStruct)
}

/// Declare one of the three data-type splitting rules: it holds the roots its splits produced.
macro_rules! split_rule {
    ($(#[$doc:meta])* $name:ident, $rname:literal) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name {
            base: crate::decompiler::core::action::RuleBase,
            proto_partial_roots: Vec<VarnodeId>,
        }

        impl $name {
            /// Construct the rule in the given group (`Rule(g, 0, name)`).
            pub fn new(group: &str) -> Self {
                $name {
                    base: crate::decompiler::core::action::RuleBase::new(group, 0, $rname),
                    proto_partial_roots: Vec::new(),
                }
            }

            /// The roots of the `PIECE` stacks the splits of this rule built since the last call;
            /// each is to be given to `Merge::registerProtoPartialRoot`.
            pub fn take_proto_partial_roots(&mut self) -> Vec<VarnodeId> {
                std::mem::take(&mut self.proto_partial_roots)
            }
        }
    };
}

split_rule!(
    /// Split a `COPY` of a structure or array into `COPY`s of its components.
    RuleSplitCopy,
    "splitcopy"
);

impl Rule for RuleSplitCopy {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiCopy]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let (invn, outvn) = (inp(d, op, 0)?, outp(d, op)?);
        let in_type = d.op_context(env).read_facing(invn, op)?;
        let out_type = d.op_context(env).def_facing(outvn)?;
        let (metain, metaout) = (metatype(env, in_type), metatype(env, out_type));
        let composite = |m| matches!(m, Metatype::PartialStruct | Metatype::Array | Metatype::Struct);
        if !composite(metain) && !composite(metaout) {
            return Ok(0);
        }
        let mut splitter = new_splitter(env);
        let done = splitter.split_copy(d, env, op, in_type, out_type)?;
        collect_roots(&mut self.proto_partial_roots, &mut splitter);
        Ok(i32::from(done))
    }

    fn reset(&mut self, _d: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.proto_partial_roots.clear();
        Ok(())
    }
}

split_rule!(
    /// Split a `LOAD` of a structure or array into `LOAD`s of its components.
    RuleSplitLoad,
    "splitload"
);

impl Rule for RuleSplitLoad {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiLoad]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let size = vn(d, outp(d, op)?).size();
        let Some(in_type) = SplitDatatype::get_value_datatype(d, env, op, size)? else { return Ok(0) };
        if !is_splittable(metatype(env, in_type)) {
            return Ok(0);
        }
        let mut splitter = new_splitter(env);
        let done = splitter.split_load(d, env, op, in_type)?;
        collect_roots(&mut self.proto_partial_roots, &mut splitter);
        Ok(i32::from(done))
    }

    fn reset(&mut self, _d: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.proto_partial_roots.clear();
        Ok(())
    }
}

split_rule!(
    /// Split a `STORE` of a structure or array into `STORE`s of its components.
    RuleSplitStore,
    "splitstore"
);

impl Rule for RuleSplitStore {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiStore]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let size = vn(d, inp(d, op, 2)?).size();
        let Some(out_type) = SplitDatatype::get_value_datatype(d, env, op, size)? else { return Ok(0) };
        if !is_splittable(metatype(env, out_type)) {
            return Ok(0);
        }
        let mut splitter = new_splitter(env);
        let done = splitter.split_store(d, env, op, out_type)?;
        collect_roots(&mut self.proto_partial_roots, &mut splitter);
        Ok(i32::from(done))
    }

    fn reset(&mut self, _d: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.proto_partial_roots.clear();
        Ok(())
    }
}

rule_struct!(
    /// Simulate the effect of `PIECE` followed by `SUBPIECE` by bypassing the `PIECE`s that the
    /// truncation does not cross (the late version of `RuleHumptyDumpty`/`RuleDumptyHump`).
    RuleDumptyHumpLate,
    "dumptyhumplate"
);

impl Rule for RuleDumptyHumpLate {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let in0 = inp(d, op, 0)?;
        let mut x = in0;
        let Some(first_piece) = def_of(d, x).filter(|&p| d.graph.ir.obank[p].code() == OpCode::CpuiPiece) else {
            return Ok(0);
        };
        let mut piece_op = first_piece;
        let out = outp(d, op)?;
        let out_size = vn(d, out).size();
        let mut trunc = vn(d, inp(d, op, 1)?).offset() as i32;
        loop {
            // Try to backtrack thru PIECE to the component x is being truncated from
            let mut trial_vn = inp(d, piece_op, 1)?; // Assume the least significant component
            let mut trial_trunc = trunc;
            if trunc >= vn(d, trial_vn).size() {
                // Test for truncation from the most significant part
                trial_trunc -= vn(d, trial_vn).size(); // How much is truncated
                trial_vn = inp(d, piece_op, 0)?;
            }
            if out_size + trial_trunc > vn(d, trial_vn).size() {
                break; // x crosses both components
            }
            x = trial_vn; // Commit to this component
            trunc = trial_trunc;
            if vn(d, x).size() == out_size {
                break; // Found matching component
            }
            let Some(next) = def_of(d, x) else { break };
            if d.graph.ir.obank[next].code() != OpCode::CpuiPiece {
                break;
            }
            piece_op = next;
        }
        if x == in0 {
            return Ok(0); // Didn't backtrack thru any PIECE
        }
        if let Some(cop) = def_of(d, x).filter(|&o| d.graph.ir.obank[o].code() == OpCode::CpuiCopy) {
            x = inp(d, cop, 0)?;
        }
        let lost = || CoreError::low("SUBPIECE input lost its PIECE");
        let remove_op = if out_size != vn(d, x).size() {
            // Component does not match size exactly. Preserve SUBPIECE.
            let remove_op = def_of(d, in0).ok_or_else(lost)?;
            if vn(d, inp(d, op, 1)?).offset() != trunc as u64 {
                let c = d.new_constant(env, 4, trunc as u64)?;
                d.op_set_input(env, op, c, 1)?;
            }
            d.op_set_input(env, op, x, 0)?;
            remove_op
        } else if vn(d, out).is_auto_live() {
            // Exact match but output address fixed. Change SUBPIECE to COPY.
            let remove_op = def_of(d, in0).ok_or_else(lost)?;
            d.op_remove_input(&env.view(), op, 1);
            d.op_set_opcode(op, OpCode::CpuiCopy);
            d.op_set_input(env, op, x, 0)?;
            remove_op
        } else {
            // Exact match. Completely replace output with component.
            d.total_replace(env, out, x)?;
            op
        };
        let remove_out = outp(d, remove_op)?;
        if vn(d, remove_out).has_no_descend() && !vn(d, remove_out).is_auto_live() {
            d.op_destroy_recursive(&env.view(), remove_op)?;
        }
        Ok(1)
    }
}

rule_struct!(
    /// A `FLOAT2FLOAT` between precisions makes the wider side a sub-float flow of the narrower.
    RuleSubfloatConvert,
    "subfloat_convert"
);

impl Rule for RuleSubfloatConvert {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiFloatFloat2float]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let invn = inp(d, op, 0)?;
        let outvn = outp(d, op)?;
        let insize = vn(d, invn).size();
        let outsize = vn(d, outvn).size();
        let (root, precision) = if outsize > insize { (outvn, insize) } else { (invn, outsize) };
        let mut flow = {
            let view = env.view();
            let mut flow = SubfloatFlow::new(d, &view, root, precision)?;
            if !flow.do_trace(d, &view)? {
                return Ok(0);
            }
            flow
        };
        flow.apply(d, env)?;
        Ok(1)
    }
}
