//! `CloneBlockOps` (`funcdata_block.cc`): cloning the p-code of a basic block, or of an
//! expression, with the data-flow patched, for node splitting and expression duplication.

use std::collections::HashMap;

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{addl_flags as vaf, op_addl_flags as oaf, pcode_op_flags as of, varnode_flags as vf};
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnvMut, Funcdata};

/// The `PcodeOp::flags` copied to a clone (`buildOpClone`).
///
/// The C++ mask names `PcodeOp::no_indirect_collapse`, which is the value `0x200` of the
/// *additional* flags enum, and applies it to the *main* flags, where `0x200` is
/// `fallthru_true`. It is reproduced as such: only a branch op carries `fallthru_true`, and a
/// branch is never cloned.
const CLONED_OP_FLAGS: u32 = of::STARTBASIC
    | of::NOCOLLAPSE
    | of::STARTMARK
    | of::NONPRINTING
    | of::HALT
    | of::BADINSTRUCTION
    | of::UNIMPLEMENTED
    | of::NORETURN
    | of::MISSING
    | of::INDIRECT_CREATION
    | of::INDIRECT_STORE
    | of::FALLTHRU_TRUE
    | of::CALCULATED_BOOL
    | of::PTRFLOW;

/// The `PcodeOp::addlflags` copied to a clone.
const CLONED_OP_ADDL_FLAGS: u32 = oaf::SPECIAL_PROP
    | oaf::SPECIAL_PRINT
    | oaf::INCIDENTAL_COPY
    | oaf::IS_CPOOL_TRANSFORMED
    | oaf::STOP_TYPE_PROPAGATION
    | oaf::STORE_UNMAPPED;

/// The `Varnode::flags` copied to the output of a clone.
const CLONED_VARNODE_FLAGS: u32 = vf::EXTERNREF
    | vf::VOLATIL
    | vf::INCIDENTAL_COPY
    | vf::READONLY
    | vf::PERSIST
    | vf::ADDRTIED
    | vf::ADDRFORCE
    | vf::NOLOCALALIAS
    | vf::SPACEBASE
    | vf::INDIRECT_CREATION
    | vf::RETURN_ADDRESS
    | vf::PRECISLO
    | vf::PRECISHI;

/// A clone and the op it was made from.
#[derive(Clone, Copy, Debug)]
struct CloneOp {
    clone_op: OpId,
    orig_op: OpId,
}

/// Machinery for cloning the p-code of a block, or of an expression, into another place of the
/// same function (`CloneBlockOps`). Make one, call [`clone_block`](Self::clone_block) or
/// [`clone_expression`](Self::clone_expression) once, and drop it.
#[derive(Debug, Default)]
pub struct CloneBlockOps {
    clone_list: Vec<CloneOp>,
    orig_to_clone: HashMap<OpId, OpId>,
}

impl CloneBlockOps {
    /// An empty cloner.
    pub fn new() -> CloneBlockOps {
        CloneBlockOps::default()
    }

    /// Make a basic clone of `op` with its control-flow properties (`buildOpClone`). A `BRANCH` is
    /// not cloned (`None`); any other branch is an error.
    fn build_op_clone(&mut self, data: &mut Funcdata, op: OpId) -> CoreResult<Option<OpId>> {
        let (is_branch, code, ninputs, addr, flags, addl) = {
            let o = &data.graph.ir.obank[op];
            (o.is_branch(), o.code(), o.num_input(), o.addr(), o.flags(), o.addl_flags())
        };
        if is_branch {
            if code != OpCode::CpuiBranch {
                return Err(CoreError::low("Cannot duplicate 2-way or n-way branch in nodeplit"));
            }
            return Ok(None);
        }
        let dup = data.new_op(ninputs, addr);
        data.op_set_opcode(dup, code);
        data.graph.ir.obank[dup].set_flag(flags & CLONED_OP_FLAGS);
        data.graph.ir.obank[dup].set_additional_flag(addl & CLONED_OP_ADDL_FLAGS);
        self.clone_list.push(CloneOp { clone_op: dup, orig_op: op }); // Map from clone to orig
        self.orig_to_clone.insert(op, dup); // Map from orig to clone
        Ok(Some(dup))
    }

    /// Clone the output varnode of `orig_op` and its flags as the output of `clone_op`
    /// (`buildVarnodeOutput`).
    fn build_varnode_output(
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        orig_op: OpId,
        clone_op: OpId,
    ) -> CoreResult<()> {
        let Some(opvn) = data.graph.ir.obank[orig_op].output() else { return Ok(()) };
        let (size, addr, vflags, aflags) = {
            let v = &data.graph.ir.vbank[opvn];
            (v.size(), v.addr(), v.flags(), v.addl_flags())
        };
        let newvn = data.new_varnode_out(env, size, &addr, clone_op)?;
        data.highs.set_varnode_flags(&mut data.graph.ir.vbank, newvn, vflags & CLONED_VARNODE_FLAGS);
        let v = &mut data.graph.ir.vbank[newvn];
        let aflags = aflags & (vaf::WRITEMASK | vaf::PTRFLOW | vaf::STACK_STORE);
        if aflags & vaf::WRITEMASK != 0 {
            v.set_write_mask();
        }
        if aflags & vaf::PTRFLOW != 0 {
            v.set_ptr_flow();
        }
        if aflags & vaf::STACK_STORE != 0 {
            v.set_stack_store();
        }
        Ok(())
    }

    /// Clone the p-code of block `b` into `bprime`, the duplicate made by splitting `b` along in
    /// edge `inedge` (`cloneBlock`).
    ///
    /// # Errors
    /// The block holds p-code that cannot be cloned (see [`Funcdata::node_split`]).
    pub fn clone_block(
        &mut self,
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        b: BlockId,
        bprime: BlockId,
        inedge: usize,
    ) -> CoreResult<()> {
        let orig_ops: Vec<OpId> = data.graph.blocks.iter_ops(b, &data.graph.ir.obank).collect();
        for orig_op in orig_ops {
            let Some(clone_op) = self.build_op_clone(data, orig_op)? else { continue };
            Self::build_varnode_output(data, env, orig_op, clone_op)?;
            data.op_insert_end(clone_op, bprime)?;
        }
        self.patch_inputs(data, env, inedge)
    }

    /// Clone the p-code in `ops` right before `follow_op` (`cloneExpression`). Returns the output
    /// of the last cloned op.
    ///
    /// # Errors
    /// Nothing was cloned, or the p-code cannot be cloned.
    pub fn clone_expression(
        &mut self,
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        ops: &[OpId],
        follow_op: OpId,
    ) -> CoreResult<VarnodeId> {
        for &orig_op in ops {
            let Some(clone_op) = self.build_op_clone(data, orig_op)? else { continue };
            Self::build_varnode_output(data, env, orig_op, clone_op)?;
            data.op_insert_before(clone_op, follow_op)?;
        }
        let Some(last) = self.clone_list.last().copied() else {
            return Err(CoreError::low("No expression to clone"));
        };
        self.patch_inputs(data, env, 0)?;
        data.graph.ir.obank[last.clone_op]
            .output()
            .ok_or_else(|| CoreError::low("Cloned expression has no output"))
    }

    /// Set the inputs of the clones (`patchInputs`). Constants and code references are
    /// duplicated, other varnodes are shared with the original ops, except that a varnode written
    /// by a cloned op becomes the clone's output. A cloned `MULTIEQUAL` becomes a `COPY` of the
    /// input of the split edge, which is removed from the original.
    fn patch_inputs(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, inedge: usize) -> CoreResult<()> {
        for pos in 0..self.clone_list.len() {
            let CloneOp { clone_op, orig_op } = self.clone_list[pos];
            let orig_code = data.graph.ir.obank[orig_op].code();
            if orig_code == OpCode::CpuiMultiequal {
                data.graph.ir.obank[clone_op].set_num_inputs(1); // One edge now goes into the new block
                data.op_set_opcode(clone_op, OpCode::CpuiCopy);
                let split_in = data.graph.ir.obank[orig_op]
                    .input(inedge)
                    .ok_or_else(|| CoreError::low("MULTIEQUAL with an empty input"))?;
                data.op_set_input(env, clone_op, split_in, 0)?;
                data.op_remove_input(&env.view(), orig_op, inedge); // One edge is removed from original block
                if data.graph.ir.obank[orig_op].num_input() == 1 {
                    data.op_set_opcode(orig_op, OpCode::CpuiCopy);
                }
            } else if orig_code == OpCode::CpuiIndirect {
                return Err(CoreError::low("Can't clone INDIRECTs"));
            } else if data.graph.ir.obank[orig_op].is_call() {
                return Err(CoreError::low("Can't clone CALLs"));
            } else {
                for i in 0..data.graph.ir.obank[clone_op].num_input() {
                    let orig_vn = data.graph.ir.obank[orig_op]
                        .input(i)
                        .ok_or_else(|| CoreError::low("Can't clone an op with an empty input"))?;
                    let v = &data.graph.ir.vbank[orig_vn];
                    let clone_vn = if v.is_constant() {
                        orig_vn
                    } else if v.is_annotation() {
                        let addr = v.addr();
                        data.new_code_ref(env, &addr)?
                    } else if v.is_free() {
                        return Err(CoreError::low("Can't clone free varnode"));
                    } else if v.is_written() {
                        let def = v.def();
                        match def.and_then(|d| self.orig_to_clone.get(&d)) {
                            Some(&c) => data.graph.ir.obank[c]
                                .output()
                                .ok_or_else(|| CoreError::low("Cloned op has no output"))?,
                            None => orig_vn,
                        }
                    } else {
                        orig_vn
                    };
                    data.op_set_input(env, clone_op, clone_vn, i)?;
                }
            }
        }
        Ok(())
    }
}
