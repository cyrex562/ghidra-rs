//! Emulation over existing ops and varnodes (`emulateutil.hh` / `emulateutil.cc`).
//!
//! # Shape
//!
//! C++ `EmulatePcodeOp` is an abstract class: it implements most operations in terms of the
//! virtual `getVarnodeValue`/`setVarnodeValue`, and leaves control flow to its derived classes
//! (the only one in the decompiler proper is `EmulateFunction`, which lives in
//! [`emulate_function`](super::emulate_function)). In Rust:
//!
//! * [`PcodeOpCore`] is the data (`glb`, `currentOp`, `lastOp`, `currentBehave`, the halt flag),
//!   built from a [`PcodeOpEnv`], the `Copy` bundle of everything borrowed from the
//!   `Architecture` and `Funcdata` (the graph, the space manager, the load image, the op
//!   behaviors).
//! * [`EmulatePcodeOp`] is a trait over [`Emulate`] with the two required value hooks and the
//!   shared operations as *provided* methods named `emulate_*`; an implementer's [`Emulate`]
//!   impl calls them where C++ would not override (and does its own thing where C++ does).
//!   Statically dispatched, never `dyn`.
//! * `Architecture::userops` (segment operations, D15) is a [`SegmentOps`] trait object slot,
//!   because user-defined segment ops are supplied by the processor specification: an open
//!   extension point.
//! * The op behaviors come from `OpBehavior::register_instructions`, indexed by opcode ordinal
//!   (C++ reaches them through `PcodeOp::getOpcode()->getBehavior()`; `TypeOp` is D14).
//!
//! `EmulateSnippet` works on raw ops and varnodes and shares only [`Emulate`]; `buildEmitter`
//! (a `PcodeEmitCache` over the snippet) is replaced by [`EmulateSnippet::push_op`], since the
//! emit cache is not ported.

use std::collections::BTreeMap;

use crate::decompiler::core::address::{calc_mask, Address, VarnodeData};
use crate::decompiler::core::ir::{FuncGraph, OpId, VarnodeId};
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::{AddrSpace, SpaceId, SpaceType};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::emulate::{Emulate, EmulateError, EmulateResult};

/// Segment operations the emulator can execute (`Architecture::userops.getSegmentOp`).
///
/// The processor specification supplies these, so this is a real extension point (D15 ports the
/// user-op table that will implement it).
pub trait SegmentOps {
    /// Run the segment op defined for `space` on `(segment, offset)`; `None` if the space has no
    /// segment op.
    fn execute(&self, space: SpaceId, in1: u64, in2: u64) -> Option<u64>;
}

/// Everything an op emulator borrows (the `glb` pointer and the function being emulated).
#[derive(Clone, Copy)]
pub struct PcodeOpEnv<'a> {
    /// The ops, varnodes and blocks being emulated.
    pub graph: &'a FuncGraph,
    /// The address spaces.
    pub mgr: &'a AddrSpaceManager,
    /// Where bytes of memory come from (`Architecture::loader`).
    pub loader: &'a dyn LoadImage,
    /// The op behaviors indexed by opcode ordinal (`OpBehavior::register_instructions`).
    pub behaviors: &'a [Option<OpBehavior>],
    /// The segment ops, if the architecture defines any.
    pub segment_ops: Option<&'a dyn SegmentOps>,
}

/// The state of an [`EmulatePcodeOp`] (`currentOp`, `lastOp`, `currentBehave`, `emu_halted`).
#[derive(Clone, Copy)]
pub struct PcodeOpCore<'a> {
    env: PcodeOpEnv<'a>,
    current_op: Option<OpId>,
    last_op: Option<OpId>,
    behave: Option<&'a OpBehavior>,
    halted: bool,
}

impl<'a> PcodeOpCore<'a> {
    /// A core with no current op, halted (`EmulatePcodeOp(g)`).
    pub fn new(env: PcodeOpEnv<'a>) -> PcodeOpCore<'a> {
        PcodeOpCore { env, current_op: None, last_op: None, behave: None, halted: true }
    }

    /// The borrowed environment.
    pub fn env(&self) -> PcodeOpEnv<'a> {
        self.env
    }

    /// The op being executed.
    pub fn current_op(&self) -> Option<OpId> {
        self.current_op
    }

    /// The last op that was executed (`lastOp`).
    pub fn last_op(&self) -> Option<OpId> {
        self.last_op
    }

    /// Record `op` as the one executed last (what `fallthruOp` does in `EmulateFunction`).
    pub fn set_last_op(&mut self, op: Option<OpId>) {
        self.last_op = op;
    }

    /// Establish the current op and its behavior (`setCurrentOp`).
    pub fn set_current_op(&mut self, op: OpId) {
        self.current_op = Some(op);
        let code = self.env.graph.ir.obank[op].code();
        self.behave = self.env.behaviors.get(code.ordinal()).and_then(|b| b.as_ref());
    }

    /// The current op, or an error if none was set.
    pub fn current_op_required(&self) -> EmulateResult<OpId> {
        self.current_op.ok_or_else(|| EmulateError::low("No current op to emulate"))
    }

    /// The behavior of the current op (`currentBehave`).
    pub fn behavior(&self) -> Option<&'a OpBehavior> {
        self.behave
    }

    /// Is the emulator halted?
    pub fn halted(&self) -> bool {
        self.halted
    }

    /// Set the halt state.
    pub fn set_halted(&mut self, val: bool) {
        self.halted = val;
    }

    fn input_vn(&self, op: OpId, slot: usize) -> EmulateResult<VarnodeId> {
        self.env.graph.ir.obank[op]
            .input(slot)
            .ok_or_else(|| EmulateError::low(format!("Emulated op is missing input {slot}")))
    }

    fn output_vn(&self, op: OpId) -> EmulateResult<VarnodeId> {
        self.env.graph.ir.obank[op]
            .output()
            .ok_or_else(|| EmulateError::low("Emulated op has no output"))
    }
}

/// Emulation based on (existing) ops and varnodes (`EmulatePcodeOp`).
///
/// An implementer provides the state ([`core`](Self::core)) and where varnode values live
/// ([`get_varnode_value`](Self::get_varnode_value), [`set_varnode_value`](Self::set_varnode_value));
/// the provided `emulate_*` methods are the shared operations. `STORE`, `CPOOLREF` and `NEW` do
/// nothing, as some tasks do not need them emulated.
pub trait EmulatePcodeOp<'a>: Emulate {
    /// The shared state.
    fn core(&self) -> &PcodeOpCore<'a>;
    /// The shared state, mutably.
    fn core_mut(&mut self) -> &mut PcodeOpCore<'a>;

    /// Set the value of a varnode in the current machine state (`setVarnodeValue`).
    fn set_varnode_value(&mut self, vn: VarnodeId, val: u64);

    /// Get the current value of a varnode from the machine state (`getVarnodeValue`).
    ///
    /// # Errors
    /// The value is read from the load image and the image cannot supply it.
    fn get_varnode_value(&self, vn: VarnodeId) -> EmulateResult<u64>;

    /// Establish the op that [`execute_current_op`](Emulate::execute_current_op) will execute
    /// next (`setCurrentOp`).
    fn set_current_op(&mut self, op: OpId) {
        self.core_mut().set_current_op(op);
    }

    /// Pull a value from the load image: `sz` bytes at `(spc, offset)`, arranged as a constant
    /// respecting the endianness of the space (`getLoadImageValue`). Like C++, eight bytes are
    /// requested from the image whatever `sz` is.
    ///
    /// # Errors
    /// [`EmulateError::DataUnavail`] if the image lacks the bytes.
    fn get_load_image_value(&self, spc: SpaceId, offset: u64, sz: i32) -> EmulateResult<u64> {
        let env = self.core().env();
        let mut buf = [0u8; 8];
        env.loader.load_fill(&mut buf, &Address::new(spc, offset))?;
        let big = env.mgr.space(spc).is_big_endian();
        let mut res = if big { u64::from_be_bytes(buf) } else { u64::from_le_bytes(buf) };
        if big && (0..8).contains(&sz) {
            res >>= (8 - sz) * 8;
        } else {
            res &= calc_mask(sz);
        }
        Ok(res)
    }

    /// The `(space, byte offset, size)` a `LOAD` reads: the space constant of input 0, the offset
    /// of input 1 scaled to bytes, and the output size.
    fn load_target(&self) -> EmulateResult<(SpaceId, u64, i32)> {
        let core = self.core();
        let op = core.current_op_required()?;
        let spc = core.env.graph.ir.vbank[core.input_vn(op, 0)?].space_from_const();
        let off = self.get_varnode_value(core.input_vn(op, 1)?)?;
        let word = core.env.mgr.get_space(spc).ok_or_else(|| EmulateError::low("Bad LOAD space"))?;
        let off = AddrSpace::address_to_byte(off, word.word_size());
        let sz = core.env.graph.ir.vbank[core.output_vn(op)?].size();
        Ok((spc, off, sz))
    }

    /// `executeUnary`.
    fn emulate_unary(&mut self) -> EmulateResult<()> {
        let core = self.core();
        let op = core.current_op_required()?;
        let graph = core.env.graph;
        let (in0, out) = (core.input_vn(op, 0)?, core.output_vn(op)?);
        let behave = core.behave.ok_or_else(|| EmulateError::low("No behavior for unary op"))?;
        let in1 = self.get_varnode_value(in0)?;
        let res = behave.evaluate_unary(
            graph.ir.vbank[out].size(),
            graph.ir.vbank[in0].size(),
            in1,
        )?;
        self.set_varnode_value(out, res);
        Ok(())
    }

    /// `executeBinary`.
    fn emulate_binary(&mut self) -> EmulateResult<()> {
        let core = self.core();
        let op = core.current_op_required()?;
        let graph = core.env.graph;
        let (in0, in1v, out) = (core.input_vn(op, 0)?, core.input_vn(op, 1)?, core.output_vn(op)?);
        let behave = core.behave.ok_or_else(|| EmulateError::low("No behavior for binary op"))?;
        let a = self.get_varnode_value(in0)?;
        let b = self.get_varnode_value(in1v)?;
        let res = behave.evaluate_binary(
            graph.ir.vbank[out].size(),
            graph.ir.vbank[in0].size(),
            a,
            b,
        )?;
        self.set_varnode_value(out, res);
        Ok(())
    }

    /// `executeLoad`: the value comes from the load image.
    fn emulate_load(&mut self) -> EmulateResult<()> {
        let (spc, off, sz) = self.load_target()?;
        let res = self.get_load_image_value(spc, off, sz)?;
        let out = {
            let core = self.core();
            core.output_vn(core.current_op_required()?)?
        };
        self.set_varnode_value(out, res);
        Ok(())
    }

    /// `executeStore`: there is nowhere to store anything, so nothing happens.
    fn emulate_store(&mut self) -> EmulateResult<()> {
        Ok(())
    }

    /// `executeCbranch`: the condition, with `BOOLEAN_FLIP` taken into account.
    fn emulate_cbranch(&mut self) -> EmulateResult<bool> {
        let core = self.core();
        let op = core.current_op_required()?;
        let flip = core.env.graph.ir.obank[op].is_boolean_flip();
        let cond = self.get_varnode_value(core.input_vn(op, 1)?)?;
        Ok((cond != 0) != flip)
    }

    /// `executeMultiequal`: copy the input of the branch we came from.
    ///
    /// # Errors
    /// The previous op is unknown or not in a predecessor block.
    fn emulate_multiequal(&mut self) -> EmulateResult<()> {
        let core = self.core();
        let graph = core.env.graph;
        let op = core.current_op_required()?;
        let fail = || EmulateError::low("Could not execute MULTIEQUAL");
        let bl = graph.ir.obank[op].parent().ok_or_else(fail)?;
        let last_bl = core
            .last_op
            .and_then(|l| graph.ir.obank[l].parent())
            .ok_or_else(fail)?;
        let blk = &graph.blocks[bl];
        let i = (0..blk.size_in()).find(|&i| blk.in_block(i) == last_bl).ok_or_else(fail)?;
        let val = self.get_varnode_value(core.input_vn(op, i)?)?;
        let out = core.output_vn(op)?;
        self.set_varnode_value(out, val);
        Ok(())
    }

    /// `executeIndirect`: assumed equivalent to a `COPY` (adequate for jump-table recovery).
    fn emulate_indirect(&mut self) -> EmulateResult<()> {
        let core = self.core();
        let op = core.current_op_required()?;
        let val = self.get_varnode_value(core.input_vn(op, 0)?)?;
        let out = core.output_vn(op)?;
        self.set_varnode_value(out, val);
        Ok(())
    }

    /// `executeSegmentOp`.
    ///
    /// # Errors
    /// No segment op is defined for the space.
    fn emulate_segment_op(&mut self) -> EmulateResult<()> {
        let core = self.core();
        let op = core.current_op_required()?;
        let spc = core.env.graph.ir.vbank[core.input_vn(op, 0)?].space_from_const();
        let missing = || EmulateError::low("Segment operand missing definition");
        let ops = core.env.segment_ops.ok_or_else(missing)?;
        let in1 = self.get_varnode_value(core.input_vn(op, 1)?)?;
        let in2 = self.get_varnode_value(core.input_vn(op, 2)?)?;
        let res = ops.execute(spc, in1, in2).ok_or_else(missing)?;
        let out = core.output_vn(op)?;
        self.set_varnode_value(out, res);
        Ok(())
    }

    /// `executeCpoolRef`: references to the constant pool are ignored.
    fn emulate_cpool_ref(&mut self) -> EmulateResult<()> {
        Ok(())
    }

    /// `executeNew`: `NEW` operations are ignored.
    fn emulate_new(&mut self) -> EmulateResult<()> {
        Ok(())
    }
}

/// Emulate a *snippet* of raw p-code out of a functional context (`EmulateSnippet`).
///
/// Control flow stays inside the snippet (p-code relative `BRANCH`/`CBRANCH`); `BRANCHIND`,
/// `CALL`, `CALLIND`, `CALLOTHER`, `STORE`, `MULTIEQUAL`, `INDIRECT`, `SEGMENTOP`, `CPOOLREF` and
/// `NEW` are errors. Expressions use only temporary registers or read from the load image. The
/// snippet is built with [`push_op`](Self::push_op) once and can be run repeatedly, calling
/// [`reset_memory`](Self::reset_memory) in between.
pub struct EmulateSnippet<'a> {
    mgr: &'a AddrSpaceManager,
    loader: &'a dyn LoadImage,
    op_list: Vec<PcodeOpRaw>,
    temp_values: BTreeMap<u64, u64>,
    pos: usize,
    halted: bool,
}

impl<'a> EmulateSnippet<'a> {
    /// An empty snippet (`EmulateSnippet(g)`).
    pub fn new(mgr: &'a AddrSpaceManager, loader: &'a dyn LoadImage) -> EmulateSnippet<'a> {
        EmulateSnippet {
            mgr,
            loader,
            op_list: Vec::new(),
            temp_values: BTreeMap::new(),
            pos: 0,
            halted: true,
        }
    }

    /// Append an op to the snippet (what the emitter of `buildEmitter` produces).
    pub fn push_op(&mut self, op: PcodeOpRaw) {
        self.op_list.push(op);
    }

    /// The ops of the snippet.
    pub fn ops(&self) -> &[PcodeOpRaw] {
        &self.op_list
    }

    /// Reset the memory state and make the first op current (`resetMemory`).
    ///
    /// # Errors
    /// The snippet has no ops.
    pub fn reset_memory(&mut self) -> EmulateResult<()> {
        self.temp_values.clear();
        self.set_current_op(0)?;
        self.halted = false;
        Ok(())
    }

    /// Make the `i`-th op current (`setCurrentOp`).
    ///
    /// # Errors
    /// `i` is out of range.
    pub fn set_current_op(&mut self, i: usize) -> EmulateResult<()> {
        if i >= self.op_list.len() {
            return Err(EmulateError::low("Snippet op index out of range"));
        }
        self.pos = i;
        Ok(())
    }

    /// Set a temporary register value by its storage offset (`setVarnodeValue(offset, val)`).
    pub fn set_temp_value(&mut self, offset: u64, val: u64) {
        self.temp_values.insert(offset, val);
    }

    /// A temporary register's value, or 0 if it was never written (`getTempValue`).
    pub fn get_temp_value(&self, offset: u64) -> u64 {
        self.temp_values.get(&offset).copied().unwrap_or(0)
    }

    /// Check the formal rules for snippet code (`checkForLegalCode`): relative branches only,
    /// writes only to temporaries, no reads of normal registers, none of the forbidden ops.
    pub fn check_for_legal_code(&self) -> bool {
        let ty = |s: SpaceId| self.mgr.get_space(s).map(AddrSpace::space_type);
        for op in &self.op_list {
            match op.opcode() {
                OpCode::CpuiBranchind
                | OpCode::CpuiCall
                | OpCode::CpuiCallind
                | OpCode::CpuiCallother
                | OpCode::CpuiStore
                | OpCode::CpuiSegmentop
                | OpCode::CpuiCpoolref
                | OpCode::CpuiNew
                | OpCode::CpuiMultiequal
                | OpCode::CpuiIndirect => return false,
                OpCode::CpuiBranch => {
                    if op.inputs().first().map(|v| ty(v.space)) != Some(Some(SpaceType::Constant)) {
                        return false; // Only relative branching allowed
                    }
                }
                _ => {}
            }
            if let Some(out) = op.output() {
                if ty(out.space) != Some(SpaceType::Internal) {
                    return false; // Can only write to temporaries
                }
            }
            if op.inputs().iter().any(|v| ty(v.space) == Some(SpaceType::Processor)) {
                return false; // Cannot read from normal registers
            }
        }
        true
    }

    fn current(&self) -> EmulateResult<&PcodeOpRaw> {
        self.op_list.get(self.pos).ok_or_else(|| EmulateError::low("No snippet op to execute"))
    }

    fn illegal(&self) -> EmulateError {
        let name = self.current().ok().and_then(|op| op.opcode().name()).unwrap_or("?");
        EmulateError::low(format!("Illegal p-code operation in snippet: {name}"))
    }

    fn get_load_image_value(&self, spc: SpaceId, offset: u64, sz: i32) -> EmulateResult<u64> {
        let mut buf = [0u8; 8];
        self.loader.load_fill(&mut buf, &Address::new(spc, offset))?;
        let big = self.mgr.space(spc).is_big_endian();
        let mut res = if big { u64::from_be_bytes(buf) } else { u64::from_le_bytes(buf) };
        if big && (0..8).contains(&sz) {
            res >>= (8 - sz) * 8;
        } else {
            res &= calc_mask(sz);
        }
        Ok(res)
    }

    /// The value of a varnode: a constant's offset, a temporary's stored value, or bytes of the
    /// load image (`getVarnodeValue`).
    ///
    /// # Errors
    /// A temporary is read before it is written, or the image lacks the bytes.
    pub fn get_varnode_value(&self, vn: &VarnodeData) -> EmulateResult<u64> {
        match self.mgr.space(vn.space).space_type() {
            SpaceType::Constant => Ok(vn.offset),
            SpaceType::Internal => self
                .temp_values
                .get(&vn.offset)
                .copied()
                .ok_or_else(|| EmulateError::low("Read before write in snippet emulation")),
            _ => self.get_load_image_value(vn.space, vn.offset, vn.size as i32),
        }
    }
}

impl Emulate for EmulateSnippet<'_> {
    fn execute_unary(&mut self) -> EmulateResult<()> {
        let op = self.current()?;
        let (inv, out) = (*op.input(0), *op.output().ok_or_else(|| self.illegal())?);
        let in1 = self.get_varnode_value(&inv)?;
        let res = op.behavior().evaluate_unary(out.size as i32, inv.size as i32, in1)?;
        self.temp_values.insert(out.offset, res);
        Ok(())
    }

    fn execute_binary(&mut self) -> EmulateResult<()> {
        let op = self.current()?;
        let (inv, inv2, out) =
            (*op.input(0), *op.input(1), *op.output().ok_or_else(|| self.illegal())?);
        let a = self.get_varnode_value(&inv)?;
        let b = self.get_varnode_value(&inv2)?;
        let res = op.behavior().evaluate_binary(out.size as i32, inv.size as i32, a, b)?;
        self.temp_values.insert(out.offset, res);
        Ok(())
    }

    fn execute_load(&mut self) -> EmulateResult<()> {
        let op = self.current()?;
        let (spcvn, offvn, out) =
            (*op.input(0), *op.input(1), *op.output().ok_or_else(|| self.illegal())?);
        let off = self.get_varnode_value(&offvn)?;
        let spc = SpaceId(spcvn.offset as u8);
        let word = self.mgr.get_space(spc).ok_or_else(|| EmulateError::low("Bad LOAD space"))?;
        let off = AddrSpace::address_to_byte(off, word.word_size());
        let res = self.get_load_image_value(spc, off, out.size as i32)?;
        self.temp_values.insert(out.offset, res);
        Ok(())
    }

    fn execute_store(&mut self) -> EmulateResult<()> {
        Err(self.illegal())
    }

    fn execute_branch(&mut self) -> EmulateResult<()> {
        let vn = *self.current()?.input(0);
        if self.mgr.space(vn.space).space_type() != SpaceType::Constant {
            return Err(EmulateError::low("Tried to emulate absolute branch in snippet code"));
        }
        let pos = self.pos as i64 + (vn.offset as i32) as i64;
        if pos < 0 || pos > self.op_list.len() as i64 {
            return Err(EmulateError::low("Relative branch out of bounds in snippet code"));
        }
        if pos as usize == self.op_list.len() {
            self.pos = pos as usize;
            self.halted = true;
            return Ok(());
        }
        self.set_current_op(pos as usize)
    }

    fn execute_cbranch(&mut self) -> EmulateResult<bool> {
        let vn = *self.current()?.input(1);
        Ok(self.get_varnode_value(&vn)? != 0)
    }

    fn execute_branchind(&mut self) -> EmulateResult<()> {
        Err(self.illegal())
    }
    fn execute_call(&mut self) -> EmulateResult<()> {
        Err(self.illegal())
    }
    fn execute_callind(&mut self) -> EmulateResult<()> {
        Err(self.illegal())
    }
    fn execute_callother(&mut self) -> EmulateResult<()> {
        Err(self.illegal())
    }
    fn execute_multiequal(&mut self) -> EmulateResult<()> {
        Err(self.illegal())
    }
    fn execute_indirect(&mut self) -> EmulateResult<()> {
        Err(self.illegal())
    }
    fn execute_segment_op(&mut self) -> EmulateResult<()> {
        Err(self.illegal())
    }
    fn execute_cpool_ref(&mut self) -> EmulateResult<()> {
        Err(self.illegal())
    }
    fn execute_new(&mut self) -> EmulateResult<()> {
        Err(self.illegal())
    }

    fn fallthru_op(&mut self) -> EmulateResult<()> {
        self.pos += 1;
        if self.pos == self.op_list.len() {
            self.halted = true;
        }
        Ok(())
    }

    fn current_behavior(&self) -> Option<OpBehavior> {
        self.op_list.get(self.pos).map(|op| op.behavior().clone())
    }

    fn halted(&self) -> bool {
        self.halted
    }

    fn set_halt(&mut self, val: bool) {
        self.halted = val;
    }

    fn set_execute_address(&mut self, _addr: &Address) -> EmulateResult<()> {
        self.set_current_op(0)
    }

    fn execute_address(&self) -> Address {
        self.op_list.get(self.pos).map_or_else(Address::default, PcodeOpRaw::addr)
    }
}
