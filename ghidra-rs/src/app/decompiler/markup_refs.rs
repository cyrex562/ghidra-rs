//! The p-code ops and variables a decompile's markup refers to, for [`ClangMarkup`].
//!
//! The markup names an op by its time (`opref`) and a variable by its create index (`varref`). In
//! Java the native decompiler's `HighFunction` answers those through `PcodeFactory.getOpRef` and
//! `getRef`; here the finished [`Funcdata`] is read once, after the function is printed, into the
//! program-model [`PcodeOp`]s and [`Varnode`]s the tokens hold.

use std::collections::HashMap;

use crate::app::decompiler::clang_token::ClangPcodeRefs;
use crate::decompiler::core::arch::ProgramDbDecompilerProgram;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::opcodes::op_code::OpCode as CoreOpCode;
use crate::program::model::pcode::{OpCode, PcodeOp, SequenceNumber, Varnode};

/// The ops and variables of one decompiled function, by the reference the markup writes.
pub(crate) struct MarkupRefs {
    ops: HashMap<i32, PcodeOp>,
    varnodes: HashMap<i32, Varnode>,
}

impl MarkupRefs {
    /// Read the live ops and variables of a printed function.
    ///
    /// An op carries its opcode, its sequence number (whose target is the address its tokens
    /// stand for) and its output when the program model can hold it. A `CALL` also carries its
    /// callee as input 0: the entry address of the call's specification (the decompiler's own
    /// input 0 is an `fspec` varnode standing for it), or the address the op calls when the call
    /// has none. No other op carries inputs, as no token reads them.
    pub(crate) fn read(
        fd: &Funcdata,
        env: &FuncEnvMut<'_, '_>,
        wrapper: &ProgramDbDecompilerProgram<'_>,
    ) -> Self {
        let ir = &fd.graph.ir;
        let spaces = env.view().arch.spaces();
        let model_varnode = |vn: crate::decompiler::core::ir::VarnodeId| {
            let v = &ir.vbank[vn];
            wrapper.to_model_address(&v.addr()).map(|addr| Varnode::new(addr, v.size()))
        };
        let mut varnodes = HashMap::new();
        for id in ir.vbank.iter_loc() {
            if let Some(vn) = model_varnode(id) {
                varnodes.insert(ir.vbank[id].create_index() as i32, vn);
            }
        }
        let mut ops = HashMap::new();
        for id in fd.ops_alive() {
            let op = &ir.obank[id];
            let (Some(site), Some(opcode)) = (
                wrapper.to_model_address(&op.addr()),
                OpCode::from_ordinal(op.code().ordinal() as i32),
            ) else {
                continue;
            };
            let mut inputs = Vec::new();
            if op.code() == CoreOpCode::CpuiCall {
                let target = match fd.get_call_specs(id, spaces).and_then(|spec| fd.call_spec(spec)) {
                    Some(spec) => wrapper
                        .to_model_address(spec.entry_address())
                        .map(|addr| Varnode::new(addr, 1)),
                    None => op.input(0).and_then(&model_varnode),
                };
                inputs.extend(target);
            }
            let output = op.output().and_then(&model_varnode);
            ops.insert(op.time() as i32, PcodeOp::new(opcode, SequenceNumber::new(site, op.time() as i32), inputs, output));
        }
        MarkupRefs { ops, varnodes }
    }
}

impl ClangPcodeRefs for MarkupRefs {
    fn get_ref(&self, refid: i32) -> Option<Varnode> {
        self.varnodes.get(&refid).cloned()
    }

    fn get_op_ref(&self, refid: i32) -> Option<PcodeOp> {
        self.ops.get(&refid).cloned()
    }
}
