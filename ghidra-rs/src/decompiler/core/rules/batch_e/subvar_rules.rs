//! `RuleSubvarAnd`, `RuleSubvarSubpiece`, `RuleSubvarCompZero`, `RuleSubvarShift`, `RuleSubvarZext`
//! and `RuleSubvarSext`: each recognizes a logical value carried in a bigger varnode and hands it
//! to [`SubvariableFlow`](crate::decompiler::core::subflow::SubvariableFlow).

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, leastsigbit_set, pcode_left, pcode_right};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::OpId;
use crate::decompiler::opcodes::op_code::OpCode;

use super::support::{inp, outp, subvar_flow, vn};

rule_struct!(
    /// A masked value, `x & 0xff`, whose result only uses the masked bits is a smaller variable.
    RuleSubvarAnd,
    "subvar_and"
);

impl Rule for RuleSubvarAnd {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let mask_vn = inp(d, op, 1)?;
        if !vn(d, mask_vn).is_constant() {
            return Ok(0);
        }
        let x = inp(d, op, 0)?;
        let outvn = outp(d, op)?;
        let consume = vn(d, outvn).consume();
        if consume != vn(d, mask_vn).offset() {
            return Ok(0);
        }
        if consume & 1 == 0 {
            return Ok(0);
        }
        let cmask = if consume == 1 {
            1
        } else {
            let mut cmask = calc_mask(vn(d, x).size()) >> 8;
            while cmask != 0 {
                if cmask == consume {
                    break;
                }
                cmask >>= 8;
            }
            cmask
        };
        if cmask == 0 {
            return Ok(0);
        }
        if vn(d, outvn).has_no_descend() {
            return Ok(0);
        }
        subvar_flow(d, env, x, cmask, false, false, false)
    }
}

rule_struct!(
    /// A `SUBPIECE` of a value whose other bytes are not consumed is a smaller variable.
    RuleSubvarSubpiece,
    "subvar_subpiece"
);

impl Rule for RuleSubvarSubpiece {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let x = inp(d, op, 0)?;
        let outvn = outp(d, op)?;
        let flowsize = vn(d, outvn).size();
        let sa = vn(d, inp(d, op, 1)?).offset() as i32;
        if i64::from(flowsize) + i64::from(sa) > 8 {
            return Ok(0); // Mask must fit in precision
        }
        let mask = pcode_left(calc_mask(flowsize), 8 * sa);
        let aggressive = vn(d, outvn).is_ptr_flow();
        if !aggressive {
            let consume = vn(d, x).consume();
            if consume & mask != consume {
                return Ok(0);
            }
            if vn(d, outvn).has_no_descend() {
                return Ok(0);
            }
        }
        let mut big = false;
        if flowsize >= 8 && vn(d, x).is_input() {
            // Vector register inputs getting truncated to what actually gets used happen
            // occasionally. SubvariableFlow deals with this special case to avoid overlapping inputs.
            if vn(d, x).lone_descend() == Some(op) {
                big = true;
            }
        }
        subvar_flow(d, env, x, mask, aggressive, false, big)
    }
}

rule_struct!(
    /// A comparison of a status-register-like value against a bit or zero tests a one-bit variable.
    RuleSubvarCompZero,
    "subvar_compzero"
);

impl Rule for RuleSubvarCompZero {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntNotequal, OpCode::CpuiIntEqual]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let cmp = inp(d, op, 1)?;
        if !vn(d, cmp).is_constant() {
            return Ok(0);
        }
        let x = inp(d, op, 0)?;
        let mask = vn(d, x).nz_mask();
        let bitnum = leastsigbit_set(mask);
        if bitnum == -1 {
            return Ok(0);
        }
        if pcode_right(mask, bitnum) != 1 {
            return Ok(0); // Check if only one bit active
        }
        // Check if the active bit is getting tested
        let tested = vn(d, cmp).offset();
        if tested != mask && tested != 0 {
            return Ok(0);
        }
        if vn(d, outp(d, op)?).has_no_descend() {
            return Ok(0);
        }
        // A basic check that the stream the bit seems to be pulled from is not fully consumed
        if vn(d, x).is_written() {
            if let Some(andop) = vn(d, x).def() {
                if d.graph.ir.obank[andop].num_input() == 0 {
                    return Ok(0);
                }
                if matches!(
                    d.graph.ir.obank[andop].code(),
                    OpCode::CpuiIntAnd | OpCode::CpuiIntOr | OpCode::CpuiIntRight
                ) {
                    let vn0 = inp(d, andop, 0)?;
                    if vn(d, vn0).is_constant() {
                        return Ok(0);
                    }
                    let mask0 = vn(d, vn0).consume() & vn(d, vn0).nz_mask();
                    let wholemask = calc_mask(vn(d, vn0).size()) & mask0;
                    // We really need a popcnt here. If the number of bits that are both consumed and
                    // not known to be zero is "big", this does not look like a few bits getting
                    // manipulated within a status register.
                    if wholemask & 0xff == 0xff {
                        return Ok(0);
                    }
                    if wholemask & 0xff00 == 0xff00 {
                        return Ok(0);
                    }
                }
            }
        }
        subvar_flow(d, env, x, mask, false, false, false)
    }
}

rule_struct!(
    /// A right shift of a one-byte value that leaves a single bit pulls out a one-bit variable.
    RuleSubvarShift,
    "subvar_shift"
);

impl Rule for RuleSubvarShift {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntRight]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let x = inp(d, op, 0)?;
        if vn(d, x).size() != 1 {
            return Ok(0);
        }
        let amount = inp(d, op, 1)?;
        if !vn(d, amount).is_constant() {
            return Ok(0);
        }
        let sa = vn(d, amount).offset() as i32;
        let mut mask = vn(d, x).nz_mask();
        if pcode_right(mask, sa) != 1 {
            return Ok(0); // Pulling out a single bit
        }
        mask = pcode_left(pcode_right(mask, sa), sa);
        if vn(d, outp(d, op)?).has_no_descend() {
            return Ok(0);
        }
        subvar_flow(d, env, x, mask, false, false, false)
    }
}

rule_struct!(
    /// A `ZEXT` of a smaller value makes the extended varnode a sub-variable of the small value.
    RuleSubvarZext,
    "subvar_zext"
);

impl Rule for RuleSubvarZext {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntZext]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let out = outp(d, op)?;
        let invn = inp(d, op, 0)?;
        let mask = calc_mask(vn(d, invn).size());
        let aggressive = vn(d, invn).is_ptr_flow();
        subvar_flow(d, env, out, mask, aggressive, false, false)
    }
}

/// A `SEXT` of a smaller value makes the extended varnode a sign-extended sub-variable
/// (`RuleSubvarSext`). Whether trimming is aggressive comes from the architecture
/// (`aggressive_ext_trim`), read at [`reset`](Rule::reset).
#[derive(Clone, Debug)]
pub struct RuleSubvarSext {
    base: crate::decompiler::core::action::RuleBase,
    /// Is it guaranteed the root is a sub-variable needing to be trimmed (`isaggressive`)?
    isaggressive: bool,
}

impl RuleSubvarSext {
    /// Construct the rule in the given group (`Rule(g, 0, "subvar_sext")`).
    pub fn new(group: &str) -> Self {
        RuleSubvarSext {
            base: crate::decompiler::core::action::RuleBase::new(group, 0, "subvar_sext"),
            isaggressive: false,
        }
    }
}

impl Rule for RuleSubvarSext {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSext]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let out = outp(d, op)?;
        let invn = inp(d, op, 0)?;
        let mask = calc_mask(vn(d, invn).size());
        subvar_flow(d, env, out, mask, self.isaggressive, true, false)
    }

    fn reset(&mut self, _d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.isaggressive = env.arch.aggressive_ext_trim();
        Ok(())
    }
}
