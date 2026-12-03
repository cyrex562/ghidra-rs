//! The display name of an op-code in context (`getOperatorName`) and the debug form of an op
//! (`printRaw`). `push` (the `PrintLanguage` emitter) belongs to the C-output port.

use std::fmt::Write;

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{op_from_iop_offset, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

use super::context::TypeOpContext;
use super::type_op::{TypeOp, TypeOpClass};

fn werr(_: std::fmt::Error) -> CoreError {
    CoreError::low("Failed to write an op")
}

/// `Varnode::printRaw(s, vn)`: the varnode, or `<null>` for a missing one.
fn print_vn<C: TypeOpContext + ?Sized>(
    cx: &C,
    vn: Option<VarnodeId>,
    w: &mut dyn Write,
) -> CoreResult<()> {
    match vn {
        None => w.write_str("<null>").map_err(werr),
        Some(v) => cx.vn(v).print_raw(cx.spaces(), cx.registers(), w),
    }
}

fn print_in<C: TypeOpContext + ?Sized>(
    cx: &C,
    op: OpId,
    slot: usize,
    w: &mut dyn Write,
) -> CoreResult<()> {
    print_vn(cx, cx.op(op).input(slot), w)
}

/// Print `(in_first, in_first+1, ...)` for the inputs from `first` on, with the parentheses only if
/// there is at least one.
fn print_args<C: TypeOpContext + ?Sized>(
    cx: &C,
    op: OpId,
    first: usize,
    w: &mut dyn Write,
) -> CoreResult<()> {
    let n = cx.op(op).num_input();
    if n > first {
        w.write_char('(').map_err(werr)?;
        print_in(cx, op, first, w)?;
        for i in first + 1..n {
            w.write_char(',').map_err(werr)?;
            print_in(cx, op, i, w)?;
        }
        w.write_char(')').map_err(werr)?;
    }
    Ok(())
}

impl TypeOp {
    /// The name of the op-code as it should be displayed in context (`getOperatorName`): sized
    /// names for the extension, carry and piece ops, the user-op name for `CALLOTHER`.
    ///
    /// # Errors
    /// A needed input or output is missing.
    pub fn get_operator_name<C: TypeOpContext + ?Sized>(&self, cx: &C, op: OpId) -> CoreResult<String> {
        use OpCode::*;
        match self.opcode {
            CpuiIntZext | CpuiIntSext | CpuiSubpiece => {
                let out = cx.vn(cx.output(op)?).size();
                Ok(format!("{}{}{}", self.name, cx.input_size(op, 0)?, out))
            }
            CpuiIntCarry | CpuiIntScarry | CpuiIntSborrow => {
                Ok(format!("{}{}", self.name, cx.input_size(op, 0)?))
            }
            CpuiPiece => Ok(format!("{}{}{}", self.name, cx.input_size(op, 0)?, cx.input_size(op, 1)?)),
            CpuiCallother => {
                if let Some(name) = cx.userop_operator_name(op) {
                    return Ok(name);
                }
                let mut res = format!("{}[", self.name);
                print_in(cx, op, 0, &mut res)?;
                res.push(']');
                Ok(res)
            }
            _ => Ok(self.name.clone()),
        }
    }

    /// Print the op for debugging (`printRaw`): `out = in0 + in1`, `*(ram,in1) = in2`, ...
    ///
    /// # Errors
    /// A needed input or output is missing, or writing fails.
    pub fn print_raw<C: TypeOpContext + ?Sized>(
        &self,
        cx: &C,
        op: OpId,
        w: &mut dyn Write,
    ) -> CoreResult<()> {
        use OpCode::*;
        let out = cx.op(op).output();
        // `out = ` (or nothing, for ops whose output is optional and absent)
        let print_opt_out = |w: &mut dyn Write| -> CoreResult<()> {
            if out.is_some() {
                print_vn(cx, out, w)?;
                w.write_str(" = ").map_err(werr)?;
            }
            Ok(())
        };
        let space_name = |slot: usize| -> CoreResult<String> {
            let vn = cx.vn(cx.input(op, slot)?);
            Ok(cx.spaces().space(vn.space_from_const()).name().to_string())
        };
        match self.opcode {
            CpuiCopy => {
                print_vn(cx, out, w)?;
                w.write_str(" = ").map_err(werr)?;
                print_in(cx, op, 0, w)
            }
            CpuiLoad => {
                print_vn(cx, out, w)?;
                write!(w, " = *({},", space_name(0)?).map_err(werr)?;
                print_in(cx, op, 1, w)?;
                w.write_char(')').map_err(werr)
            }
            CpuiStore => {
                write!(w, "*({},", space_name(0)?).map_err(werr)?;
                print_in(cx, op, 1, w)?;
                w.write_str(") = ").map_err(werr)?;
                print_in(cx, op, 2, w)
            }
            CpuiBranch => {
                write!(w, "{} ", self.name).map_err(werr)?;
                match cx.parent_out_headers(op) {
                    Some(h) if h.len() == 1 => w.write_str(&h[0]).map_err(werr),
                    _ => print_in(cx, op, 0, w),
                }
            }
            CpuiCbranch => {
                write!(w, "{} ", self.name).map_err(werr)?;
                let mut false_out = None;
                match cx.parent_out_headers(op) {
                    Some(h) if h.len() == 2 => {
                        w.write_str(&h[1]).map_err(werr)?; // the true out-block
                        false_out = Some(h[0].clone());
                    }
                    // Print the distant (non-fallthru) destination
                    _ => print_in(cx, op, 0, w)?,
                }
                w.write_str(" if (").map_err(werr)?;
                print_in(cx, op, 1, w)?;
                w.write_str(if cx.op(op).is_boolean_flip() { " == 0)" } else { " != 0)" })
                    .map_err(werr)?;
                if let Some(f) = false_out {
                    w.write_str(" else ").map_err(werr)?;
                    w.write_str(&f).map_err(werr)?;
                }
                Ok(())
            }
            CpuiBranchind => {
                write!(w, "{} ", self.name).map_err(werr)?;
                print_in(cx, op, 0, w)
            }
            CpuiCall => {
                print_opt_out(w)?;
                write!(w, "{} ", self.name).map_err(werr)?;
                print_in(cx, op, 0, w)?;
                print_args(cx, op, 1, w)
            }
            CpuiCallind => {
                print_opt_out(w)?;
                w.write_str(&self.name).map_err(werr)?;
                print_in(cx, op, 0, w)?;
                print_args(cx, op, 1, w)
            }
            CpuiCallother => {
                print_opt_out(w)?;
                w.write_str(&self.get_operator_name(cx, op)?).map_err(werr)?;
                print_args(cx, op, 1, w)
            }
            CpuiReturn => {
                w.write_str(&self.name).map_err(werr)?;
                let n = cx.op(op).num_input();
                if n >= 1 {
                    w.write_char('(').map_err(werr)?;
                    print_in(cx, op, 0, w)?;
                    w.write_char(')').map_err(werr)?;
                }
                if n > 1 {
                    w.write_char(' ').map_err(werr)?;
                    print_in(cx, op, 1, w)?;
                    for i in 2..n {
                        w.write_char(',').map_err(werr)?;
                        print_in(cx, op, i, w)?;
                    }
                }
                Ok(())
            }
            CpuiMultiequal => {
                print_vn(cx, out, w)?;
                w.write_str(" = ").map_err(werr)?;
                print_in(cx, op, 0, w)?;
                let n = cx.op(op).num_input();
                let opname = self.get_operator_name(cx, op)?;
                if n == 1 {
                    write!(w, " {opname}").map_err(werr)?;
                }
                for i in 1..n {
                    write!(w, " {opname} ").map_err(werr)?;
                    print_in(cx, op, i, w)?;
                }
                Ok(())
            }
            CpuiIndirect => {
                print_vn(cx, out, w)?;
                w.write_str(" = ").map_err(werr)?;
                if cx.op(op).is_indirect_creation() {
                    w.write_str("[create] ").map_err(werr)?;
                } else {
                    print_in(cx, op, 0, w)?;
                    write!(w, " {} ", self.get_operator_name(cx, op)?).map_err(werr)?;
                }
                // `IopSpace::printRaw`: the INDIRECT's target op is printed by its `SeqNum`
                match cx.op(op).input(1).map(|v| cx.vn(v)) {
                    Some(iop) if cx.spaces().space(iop.space()).space_type() == SpaceType::Iop => {
                        let target = op_from_iop_offset(iop.offset());
                        w.write_char('i').map_err(werr)?;
                        cx.op(target).seq_num().print(cx.spaces(), w).map_err(werr)?;
                        w.write_str("(free)").map_err(werr)
                    }
                    _ => print_in(cx, op, 1, w),
                }
            }
            CpuiCast => {
                print_vn(cx, out, w)?;
                write!(w, " = {} ", self.name).map_err(werr)?;
                print_in(cx, op, 0, w)
            }
            CpuiPtradd => {
                print_vn(cx, out, w)?;
                w.write_str(" = ").map_err(werr)?;
                print_in(cx, op, 0, w)?;
                write!(w, " {} ", self.name).map_err(werr)?;
                print_in(cx, op, 1, w)?;
                w.write_str("(*").map_err(werr)?;
                print_in(cx, op, 2, w)?;
                w.write_char(')').map_err(werr)
            }
            CpuiPtrsub => {
                print_vn(cx, out, w)?;
                w.write_str(" = ").map_err(werr)?;
                print_in(cx, op, 0, w)?;
                write!(w, " {} ", self.name).map_err(werr)?;
                print_in(cx, op, 1, w)
            }
            CpuiSegmentop => {
                print_opt_out(w)?;
                w.write_str(&self.get_operator_name(cx, op)?).map_err(werr)?;
                write!(w, "({},", space_name(0)?).map_err(werr)?;
                print_in(cx, op, 1, w)?;
                w.write_char(',').map_err(werr)?;
                print_in(cx, op, 2, w)?;
                w.write_char(')').map_err(werr)
            }
            CpuiCpoolref => {
                print_opt_out(w)?;
                w.write_str(&self.get_operator_name(cx, op)?).map_err(werr)?;
                let refs = self.cpool_refs(cx, op)?;
                if let Some(rec) = cx.cpool_record(&refs) {
                    write!(w, "_{}", rec.token).map_err(werr)?;
                }
                w.write_char('(').map_err(werr)?;
                print_in(cx, op, 0, w)?;
                for i in 2..cx.op(op).num_input() {
                    w.write_char(',').map_err(werr)?;
                    print_in(cx, op, i, w)?;
                }
                w.write_char(')').map_err(werr)
            }
            CpuiNew => {
                print_opt_out(w)?;
                w.write_str(&self.get_operator_name(cx, op)?).map_err(werr)?;
                w.write_char('(').map_err(werr)?;
                print_in(cx, op, 0, w)?;
                for i in 1..cx.op(op).num_input() {
                    w.write_char(',').map_err(werr)?;
                    print_in(cx, op, i, w)?;
                }
                w.write_char(')').map_err(werr)
            }
            CpuiFloatNeg => {
                print_vn(cx, out, w)?;
                w.write_str(" = f- ").map_err(werr)?;
                print_in(cx, op, 0, w)
            }
            _ => self.print_generic(cx, op, w),
        }
    }

    /// `TypeOpBinary/Unary/Func::printRaw`, with the per-op-code operator spelling.
    fn print_generic<C: TypeOpContext + ?Sized>(
        &self,
        cx: &C,
        op: OpId,
        w: &mut dyn Write,
    ) -> CoreResult<()> {
        use OpCode::*;
        let out = cx.op(op).output();
        print_vn(cx, out, w)?;
        match self.class {
            TypeOpClass::Binary => {
                let spelled = match self.opcode {
                    CpuiIntSless => Some(" s< "),
                    CpuiIntSlessequal => Some(" s<= "),
                    CpuiIntSright => Some(" s>> "),
                    CpuiIntSdiv => Some(" s/ "),
                    CpuiIntSrem => Some(" s% "),
                    CpuiFloatEqual => Some(" f== "),
                    CpuiFloatNotequal => Some(" f!= "),
                    CpuiFloatLess => Some(" f< "),
                    CpuiFloatLessequal => Some(" f<= "),
                    CpuiFloatAdd => Some(" f+ "),
                    CpuiFloatDiv => Some(" f/ "),
                    CpuiFloatMult => Some(" f* "),
                    CpuiFloatSub => Some(" f- "),
                    _ => None,
                };
                w.write_str(" = ").map_err(werr)?;
                print_in(cx, op, 0, w)?;
                match spelled {
                    Some(s) => w.write_str(s).map_err(werr)?,
                    None => write!(w, " {} ", self.get_operator_name(cx, op)?).map_err(werr)?,
                }
                print_in(cx, op, 1, w)
            }
            TypeOpClass::Unary => {
                write!(w, " = {} ", self.get_operator_name(cx, op)?).map_err(werr)?;
                print_in(cx, op, 0, w)
            }
            TypeOpClass::Func => {
                write!(w, " = {}", self.get_operator_name(cx, op)?).map_err(werr)?;
                w.write_char('(').map_err(werr)?;
                print_in(cx, op, 0, w)?;
                for i in 1..cx.op(op).num_input() {
                    w.write_char(',').map_err(werr)?;
                    print_in(cx, op, i, w)?;
                }
                w.write_char(')').map_err(werr)
            }
            TypeOpClass::Plain => Err(CoreError::low(format!(
                "No raw form for op-code {:?}",
                self.opcode
            ))),
        }
    }

    /// The debug form of `op` (`PcodeOp::printRaw`) as a string.
    ///
    /// # Errors
    /// As [`TypeOp::print_raw`].
    pub fn raw_string<C: TypeOpContext + ?Sized>(&self, cx: &C, op: OpId) -> CoreResult<String> {
        let mut s = String::new();
        self.print_raw(cx, op, &mut s)?;
        Ok(s)
    }
}
