//! The `Funcdata` methods that drive flow: `followFlow`, `truncatedFlow`, and
//! `PcodeEmitFd::dump`, which turns raw p-code into ops.

use crate::decompiler::core::action::Action;
use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{CalleeInfo, FuncCallSpecs};
use crate::decompiler::core::funcdata::{func_flags, FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{varnode_flags as vf, OpId, VarnodeId};
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

use super::info::FlowInfo;
use super::{FlowCx, FlowFunctions, FlowOptions};

impl Funcdata {
    /// Turn one raw p-code op into an op of this function (`PcodeEmitFd::dump`). `default_addr`
    /// is the address of the op if the raw op carries none.
    ///
    /// # Errors
    /// A varnode of the op cannot be created.
    pub fn dump_raw_op(&mut self, env: &mut FuncEnvMut<'_, '_>, raw: &PcodeOpRaw, default_addr: Address) -> CoreResult<OpId> {
        let mut addr = raw.addr();
        if addr.is_invalid() {
            addr = default_addr;
        }
        let isize = raw.num_input();
        let op = self.new_op(isize, addr);
        if let Some(out) = raw.output() {
            let oaddr = Address::new(out.space, out.offset);
            self.new_varnode_out(env, out.size as i32, &oaddr, op)?;
        }
        self.op_set_opcode(op, raw.opcode());
        let mut i = 0;
        if self.graph.ir.obank[op].is_code_ref() && isize > 0 {
            // Is the first input parameter a code reference
            let v = raw.input(0);
            let addrcode = Address::new(v.space, v.offset);
            let cr = self.new_code_ref(env, &addrcode)?;
            self.op_set_input(env, op, cr, 0)?;
            i += 1;
        }
        while i < isize {
            let v = raw.input(i);
            let vn = self.new_varnode(env, v.size as i32, &Address::new(v.space, v.offset), None)?;
            self.op_set_input(env, op, vn, i)?;
            i += 1;
        }
        Ok(op)
    }

    /// Generate the raw p-code and the basic blocks of the function (`followFlow`).
    ///
    /// Flow is followed from the entry point, bounded by `[baddr, eaddr]`; the call
    /// specifications are made, injections performed, and the size, unimplemented and bad-data
    /// properties of the function set. Does nothing if the function already has ops (which is an
    /// error unless the blocks were generated).
    ///
    /// # Errors
    /// The function was loaded for in-lining, or flow generation fails (see [`FlowInfo`]).
    pub fn follow_flow(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        funcs: &dyn FlowFunctions,
        opts: &FlowOptions,
        baddr: Address,
        eaddr: Address,
    ) -> CoreResult<()> {
        self.follow_flow_with_jump_tables(env, funcs, opts, baddr, eaddr, None)
    }

    /// [`follow_flow`](Self::follow_flow) that also recovers the jump tables of the function:
    /// `jump_root` is the `jumptable` root action (derived by the caller from the action
    /// database), run on the partial functions made for each batch of indirect jumps. With
    /// `None` no table is recovered and every indirect jump without one becomes a call.
    ///
    /// # Errors
    /// As [`follow_flow`](Self::follow_flow), and the failures of recovering a jump table that
    /// C++ lets escape.
    pub fn follow_flow_with_jump_tables(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        funcs: &dyn FlowFunctions,
        opts: &FlowOptions,
        baddr: Address,
        eaddr: Address,
        jump_root: Option<&mut Action>,
    ) -> CoreResult<()> {
        if !self.graph.ir.obank.is_empty() {
            if self.flags() & func_flags::BLOCKS_GENERATED == 0 {
                return Err(CoreError::low("Function loaded for inlining"));
            }
            return Ok(()); // Already translated
        }
        let mut flow = FlowInfo::new(self.address(), self.override_().has_pcode_override(), opts);
        flow.set_range(baddr, eaddr);
        let mut cx = FlowCx { fd: self, env, funcs, jump_root };
        flow.generate_ops(&mut cx)?;
        // Cannot keep track of function sizes in general because of non-contiguous functions
        cx.fd.set_size(flow.size());
        flow.generate_blocks(&mut cx)?;
        let unreachable = self.has_unreachable_blocks();
        self.set_blocks_generated(unreachable);
        self.switch_over_jump_tables(&env.view(), &flow)?;
        if flow.has_unimplemented() {
            let bad = self.has_bad_data();
            self.set_flow_flags(true, bad);
        }
        if flow.has_bad_data() {
            let unimpl = self.has_unimplemented();
            self.set_flow_flags(unimpl, true);
        }
        Ok(())
    }

    /// Begin the processing of the function (`startProcessing`): generate the flow of the whole
    /// address space the function is in, build the blocks, sort the call specifications and
    /// set up heritage (its per-space bookkeeping and the dead-code delays of the overrides).
    ///
    /// # Errors
    /// Processing was already started, or flow generation fails.
    pub fn start_processing(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        funcs: &dyn FlowFunctions,
        opts: &FlowOptions,
    ) -> CoreResult<()> {
        self.start_processing_with_jump_tables(env, funcs, opts, None)
    }

    /// [`start_processing`](Self::start_processing) that recovers the jump tables of the function
    /// with the `jumptable` root `jump_root` (see
    /// [`follow_flow_with_jump_tables`](Self::follow_flow_with_jump_tables)).
    ///
    /// # Errors
    /// As [`start_processing`](Self::start_processing).
    pub fn start_processing_with_jump_tables(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        funcs: &dyn FlowFunctions,
        opts: &FlowOptions,
        jump_root: Option<&mut Action>,
    ) -> CoreResult<()> {
        self.mark_processing_started()?;
        if self.func_proto().is_inline() {
            self.warning_header("This is an inlined function");
        }
        if let Some(scope) = self.scope_local() {
            env.db.clear_unlocked(scope, env.types)?;
        }
        self.func_proto_mut().clear_unlocked_output(env)?;
        let space = self.address().space;
        let baddr = Address::new(space, 0);
        let eaddr = Address::new(space, u64::MAX);
        self.follow_flow_with_jump_tables(env, funcs, opts, baddr, eaddr, jump_root)?;
        self.structure_reset()?;
        self.sort_call_specs(); // Must come after structure reset
        self.build_heritage_info_list(&env.view());
        self.apply_dead_code_delay()
    }

    /// Generate a clone with truncated control-flow of a partially followed function
    /// (`truncatedFlow`): the raw p-code and the call specifications of `fd` are cloned, and the
    /// basic blocks are generated from the partial `flow`. The jump tables of `fd` whose `BRANCHIND` is linked are cloned.
    ///
    /// # Errors
    /// This function already has ops, or flow generation fails.
    pub fn truncated_flow(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        funcs: &dyn FlowFunctions,
        fd: &Funcdata,
        flow: &FlowInfo,
    ) -> CoreResult<()> {
        if !self.graph.ir.obank.is_empty() {
            return Err(CoreError::low("Trying to do truncated flow on pre-existing pcode"));
        }
        // Clone the raw pcode
        let src_ops: Vec<OpId> = fd.graph.ir.obank.iter_dead().collect();
        for op in src_ops {
            self.clone_op_raw(env, fd, op)?;
        }
        self.graph.ir.obank.set_uniq_id(fd.graph.ir.obank.uniq_id());

        // Clone callspecs
        for &oldid in fd.call_spec_ids() {
            let Some(oldspec) = fd.call_spec(oldid) else { continue };
            let oldseq = fd.graph.ir.obank[oldspec.op()].seq_num();
            let newop = self
                .find_op(oldseq)
                .ok_or_else(|| CoreError::low("Could not find the op of a call specification in the clone"))?;
            let invn0 = self.graph.ir.obank[newop].input(0);
            let is_fspec = invn0.is_some_and(|vn| {
                let sp = self.graph.ir.vbank[vn].space();
                env.arch.spaces().space(sp).space_type() == SpaceType::Fspec
            });
            let target = invn0.map_or_else(Address::invalid, |vn| self.graph.ir.vbank[vn].addr());
            // A clone of the op's call is made with the entry address that `FuncCallSpecs(op)` finds
            let entry = FuncCallSpecs::entry_from_call_input(&target, env.arch.spaces(), |id| {
                fd.call_spec(id).map(|c| *c.entry_address())
            });
            let entry = if self.graph.ir.obank[newop].code() == OpCode::CpuiCall { entry } else { Address::invalid() };
            let callee = oldspec
                .funcdata()
                .map(|id| CalleeInfo { id, address: *oldspec.entry_address(), display_name: oldspec.name() });
            let newspec = oldspec.clone_for_op(newop, entry, callee)?;
            let newid = self.add_call_specs(newspec);
            if is_fspec {
                // Replace embedded pointer to callspec
                let newvn0 = self.new_varnode_call_specs(env, newid)?;
                self.op_set_input(env, newop, newvn0, 0)?;
                if let Some(old) = invn0 {
                    self.delete_varnode(old)?;
                }
            }
        }

        // Clone the jumptables
        for jt in fd.jump_tables() {
            let Some(indop) = jt.indirect_op() else {
                continue; // If the indirect op has not been linked, this is probably a jumptable override that has not been reached by the flow yet, so we ignore/truncate it
            };
            let newop = self
                .find_op(fd.graph.ir.obank[indop].seq_num())
                .ok_or_else(|| CoreError::low("Could not trace jumptable across partial clone"))?;
            let mut jtclone = jt.partial_clone();
            jtclone.set_indirect_op(&self.graph, newop);
            self.push_jump_table(jtclone);
        }

        // Clone the flow, with its pending addresses and visited instructions
        let mut partialflow = FlowInfo::new_from(flow, self.address(), self.override_().has_pcode_override());
        let mut cx = FlowCx { fd: self, env, funcs, jump_root: None };
        if partialflow.has_inject() {
            partialflow.inject_pcode(&mut cx)?;
        }
        // Clear error reporting flags. Keep possible unreachable flag
        partialflow.clear_flags(!super::flow_flags::POSSIBLE_UNREACHABLE);
        partialflow.generate_blocks(&mut cx)?; // Generate basic blocks for partial flow
        for (msg, addr) in std::mem::take(&mut partialflow.inline_warnings) {
            cx.fd.warning(&msg, addr);
        }
        let unreachable = self.has_unreachable_blocks();
        self.set_blocks_generated(unreachable);
        Ok(())
    }

    /// Clone an op of another function into this one with the same sequence number
    /// (`cloneOp` of a function's own op is D14's `clone_op`; flow clones from another function): the op-code, the instruction and block start
    /// marks, the output and the inputs, whose varnodes are cloned with only the properties
    /// that carry between copies of a function.
    fn clone_op_raw(&mut self, env: &mut FuncEnvMut<'_, '_>, src: &Funcdata, op: OpId) -> CoreResult<OpId> {
        let seq = src.graph.ir.obank[op].seq_num();
        self.clone_op_raw_seq(env, src, op, seq)
    }

    /// [`clone_op_raw`](Self::clone_op_raw) giving the clone the sequence number `seq`
    /// (`cloneOp(op, seq)`, which in-lining uses across two functions).
    pub(super) fn clone_op_raw_seq(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        src: &Funcdata,
        op: OpId,
        seq: crate::decompiler::core::address::SeqNum,
    ) -> CoreResult<OpId> {
        let sop = &src.graph.ir.obank[op];
        let newop = self.new_op_seq(sop.num_input(), seq)?;
        self.op_set_opcode(newop, sop.code());
        let fl = sop.flags() & (crate::decompiler::core::ir::pcode_op_flags::STARTMARK | crate::decompiler::core::ir::pcode_op_flags::STARTBASIC);
        self.graph.ir.obank[newop].set_flag(fl);
        if let Some(out) = sop.output() {
            let nvn = self.clone_varnode_from(&env.view(), src, out);
            self.op_set_output(env, newop, nvn)?;
        }
        for i in 0..sop.num_input() {
            if let Some(vn) = sop.input(i) {
                let nvn = self.clone_varnode_from(&env.view(), src, vn);
                self.op_set_input(env, newop, nvn, i)?;
            }
        }
        Ok(newop)
    }

    /// Clone a varnode of another function into this one (`cloneVarnode`).
    fn clone_varnode_from(&mut self, env: &FuncEnv<'_, '_>, src: &Funcdata, vn: VarnodeId) -> VarnodeId {
        let v = &src.graph.ir.vbank[vn];
        let (size, addr, ty, flags) = (v.size(), v.addr(), v.ty(), v.flags());
        let newvn = self.graph.ir.vbank.create(size, addr, ty, env.arch.spaces());
        let keep = vf::ANNOTATION
            | vf::EXTERNREF
            | vf::READONLY
            | vf::PERSIST
            | vf::ADDRTIED
            | vf::ADDRFORCE
            | vf::INDIRECT_CREATION
            | vf::INCIDENTAL_COPY
            | vf::VOLATIL
            | vf::MAPPED;
        self.graph.ir.vbank[newvn].set_flags(flags & keep);
        newvn
    }
}
