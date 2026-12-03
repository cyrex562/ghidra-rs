//! `FlowInfo`: the state of control-flow generation and the walk that generates the raw ops
//! (`flow.hh`, `flow.cc`).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use crate::decompiler::core::address::{Address, SeqNum};
use crate::decompiler::core::arch::InstrPcodeError;
use crate::decompiler::core::database::FlowOverride;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::CallSpecId;
use crate::decompiler::core::ir::{pcode_op_flags as of, Chain, OpId, PcodeOpBank};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::userop::UserOpKind;
use crate::decompiler::opcodes::op_code::OpCode;

use super::flow_flags as ff;
use super::{FlowCx, FlowOptions};

/// What is known of a machine instruction that has been visited (`FlowInfo::VisitStat`).
#[derive(Clone, Copy, Debug)]
pub(super) struct VisitStat {
    /// Sequence number of the first op of the instruction, invalid if it has no p-code.
    pub(super) seqnum: SeqNum,
    /// Number of bytes of the instruction (the fall-through distance).
    pub(super) size: i32,
}

/// A class for generating the control-flow structure of a single function (`FlowInfo`).
///
/// [`generate_ops`](Self::generate_ops) follows every flow reachable from the function's entry
/// point and leaves the raw ops on the dead list of the function's op bank;
/// [`generate_blocks`](Self::generate_blocks) assigns them to basic blocks. The object holds only
/// the traversal state; the function, the architecture and the other functions of the program
/// come with each call as a [`FlowCx`].
#[derive(Clone, Debug)]
pub struct FlowInfo {
    pub(super) unprocessed: Vec<Address>,
    pub(super) addrlist: Vec<Address>,
    pub(super) tablelist: Vec<OpId>,
    pub(super) injectlist: Vec<Option<OpId>>,
    pub(super) visited: BTreeMap<Address, VisitStat>,
    pub(super) block_edge1: Vec<OpId>,
    pub(super) block_edge2: Vec<OpId>,
    insn_count: u32,
    insn_max: u32,
    baddr: Address,
    eaddr: Address,
    minaddr: Address,
    maxaddr: Address,
    flowoverride_present: bool,
    flags: u32,
    baddata_count: u32,
    max_baddata: u32,
    /// The architecture-wide options this flow started from (`glb->flowoptions` and friends),
    /// which an in-lined function's flow starts from too.
    pub(super) opts: FlowOptions,
    /// The addresses of the functions of the active in-lining chain (`inline_recursion`); `None`
    /// until the first in-lining. It is shared by the whole chain: a nested flow borrows it while
    /// it runs (`forwardRecursion`).
    pub(super) inline_recursion: Option<BTreeSet<Address>>,
    /// Is this flow part of an in-lining chain below its head (`inline_head != &data`)? A nested
    /// flow cannot reach the head function, so its in-lining warnings wait in `inline_warnings`.
    pub(super) inline_nested: bool,
    /// Warnings for the head of the in-lining chain, collected by a nested flow.
    pub(super) inline_warnings: Vec<(String, Address)>,
}

impl FlowCx<'_, '_, '_> {
    /// The next op on the dead list (`++getInsertIter()`).
    pub(super) fn next_dead(&self, op: OpId) -> Option<OpId> {
        self.fd.graph.ir.obank.chain_next(op, Chain::Insert)
    }

    /// The address of input `slot` of `op` (`op->getIn(slot)->getAddr()`).
    pub(super) fn in_addr(&self, op: OpId, slot: usize) -> CoreResult<Address> {
        let ir = &self.fd.graph.ir;
        let vn = ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Flow op is missing an input"))?;
        Ok(ir.vbank[vn].addr())
    }

    /// `printRaw` of an address with the name of its space, `(space,offset)`.
    pub(super) fn describe(&self, addr: &Address) -> String {
        let spaces = self.env.arch.spaces();
        let mut s = format!("({},", spaces.space(addr.space).name());
        let _ = addr.print_raw(spaces, &mut s);
        s.push(')');
        s
    }

    /// Create an artificial halt, a special form of `RETURN` (`artificialHalt`): `flag` is the
    /// kind (bad instruction, unimplemented, missing, no-return) or zero.
    pub(super) fn artificial_halt(&mut self, addr: Address, flag: u32) -> CoreResult<OpId> {
        let haltop = self.fd.new_op(1, addr);
        self.fd.op_set_opcode(haltop, OpCode::CpuiReturn);
        let one = self.fd.new_constant(self.env, 4, 1)?;
        self.fd.op_set_input(self.env, haltop, one, 0)?;
        if flag != 0 {
            self.fd.op_mark_halt(haltop, flag)?; // What kind of halt
        }
        Ok(haltop)
    }
}

impl FlowInfo {
    /// Prepare to trace the flow of a new function whose entry point is `entry` and whose
    /// `override_flow` registry says whether flow overrides exist (the `FlowInfo` constructor).
    pub fn new(entry: Address, flowoverride_present: bool, opts: &FlowOptions) -> FlowInfo {
        FlowInfo {
            unprocessed: Vec::new(),
            addrlist: Vec::new(),
            tablelist: Vec::new(),
            injectlist: Vec::new(),
            visited: BTreeMap::new(),
            block_edge1: Vec::new(),
            block_edge2: Vec::new(),
            insn_count: 0,
            insn_max: opts.max_instructions,
            baddr: Address::new(entry.space, 0),
            eaddr: Address::new(entry.space, u64::MAX),
            minaddr: entry,
            maxaddr: entry,
            flowoverride_present,
            flags: opts.flags,
            baddata_count: 0,
            max_baddata: opts.max_baddata,
            opts: *opts,
            inline_recursion: None,
            inline_nested: false,
            inline_warnings: Vec::new(),
        }
    }

    /// Prepare a new flow cloned from an existing flow (the cloning constructor): the
    /// configuration and the address information are copied; the ops must already be cloned
    /// within the new function, whose entry point is `entry`.
    pub fn new_from(op2: &FlowInfo, entry: Address, flowoverride_present: bool) -> FlowInfo {
        FlowInfo {
            unprocessed: op2.unprocessed.clone(),
            addrlist: op2.addrlist.clone(),
            tablelist: Vec::new(),
            injectlist: Vec::new(),
            visited: op2.visited.clone(),
            block_edge1: Vec::new(),
            block_edge2: Vec::new(),
            insn_count: op2.insn_count,
            insn_max: op2.insn_max,
            baddr: op2.baddr,
            eaddr: op2.eaddr,
            minaddr: entry,
            maxaddr: entry,
            flowoverride_present,
            flags: op2.flags,
            baddata_count: op2.baddata_count,
            max_baddata: op2.max_baddata,
            opts: op2.opts,
            inline_recursion: op2.inline_recursion.clone(),
            inline_nested: op2.inline_recursion.is_some(),
            inline_warnings: Vec::new(),
        }
    }

    /// Establish the flow bounds (`setRange`).
    pub fn set_range(&mut self, b: Address, e: Address) {
        self.baddr = b;
        self.eaddr = e;
    }

    /// Set the maximum number of instructions (`setMaximumInstructions`).
    pub fn set_maximum_instructions(&mut self, max: u32) {
        self.insn_max = max;
    }

    /// Enable options (`setFlags`).
    pub fn set_flags(&mut self, val: u32) {
        self.flags |= val;
    }

    /// Disable options (`clearFlags`).
    pub fn clear_flags(&mut self, val: u32) {
        self.flags &= !val;
    }

    /// The number of bytes covered by the flow (`getSize`).
    pub fn size(&self) -> i32 {
        self.maxaddr.offset.wrapping_sub(self.minaddr.offset) as i32
    }

    /// May a `CALL` converted to a `BRANCH` have left unreachable code (`hasPossibleUnreachable`)?
    pub fn has_possible_unreachable(&self) -> bool {
        self.flags & ff::POSSIBLE_UNREACHABLE != 0
    }

    /// Note that unreachable ops may exist (`setPossibleUnreachable`).
    pub(super) fn set_possible_unreachable(&mut self) {
        self.flags |= ff::POSSIBLE_UNREACHABLE;
    }

    /// Does the flow have ops that need injection (`hasInject`)?
    pub fn has_inject(&self) -> bool {
        !self.injectlist.is_empty()
    }

    /// Did the flow reach unimplemented instructions (`hasUnimplemented`)?
    pub fn has_unimplemented(&self) -> bool {
        self.flags & ff::UNIMPLEMENTED_PRESENT != 0
    }

    /// Did the flow reach inaccessible data (`hasBadData`)?
    pub fn has_bad_data(&self) -> bool {
        self.flags & ff::BADDATA_PRESENT != 0
    }

    /// Did the flow go out of bounds (`hasOutOfBounds`)?
    pub fn has_out_of_bounds(&self) -> bool {
        self.flags & ff::OUTOFBOUNDS_PRESENT != 0
    }

    /// Did the flow reinterpret bytes (`hasReinterpreted`)?
    pub fn has_reinterpreted(&self) -> bool {
        self.flags & ff::REINTERPRETED_PRESENT != 0
    }

    /// Did the flow reach the instruction limit (`hasTooManyInstructions`)?
    pub fn has_too_many_instructions(&self) -> bool {
        self.flags & ff::TOOMANYINSTRUCTIONS_PRESENT != 0
    }

    /// Is the flow generated to in-line a function (`isFlowForInline`)?
    pub fn is_flow_for_inline(&self) -> bool {
        self.flags & ff::FLOW_FORINLINE != 0
    }

    /// Should jump-table recovery record the table structure (`doesJumpRecord`)?
    pub fn does_jump_record(&self) -> bool {
        self.flags & ff::RECORD_JUMPLOADS != 0
    }

    /// The indirect jumps seen so far whose tables were not recovered (`tablelist`).
    pub fn pending_indirect_jumps(&self) -> &[OpId] {
        &self.tablelist
    }

    /// The addresses to which flow was truncated: out of range, or never reached (`unprocessed`).
    pub fn unprocessed(&self) -> &[Address] {
        &self.unprocessed
    }

    /// The machine instructions visited, by address, with their sizes in bytes.
    pub fn visited_instructions(&self) -> impl Iterator<Item = (Address, i32)> + '_ {
        self.visited.iter().map(|(a, st)| (*a, st.size))
    }

    fn clear_properties(&mut self) {
        self.flags &= !(ff::UNIMPLEMENTED_PRESENT | ff::BADDATA_PRESENT | ff::OUTOFBOUNDS_PRESENT);
        self.insn_count = 0;
        self.baddata_count = 0;
    }

    fn seen_instruction(&self, addr: &Address) -> bool {
        self.visited.contains_key(addr)
    }

    /// The last visited instruction that starts at or before `addr` (`upper_bound` then `--`).
    pub(super) fn instruction_at_or_before(&self, addr: &Address) -> Option<(Address, VisitStat)> {
        self.visited.range(..=*addr).next_back().map(|(a, st)| (*a, *st))
    }

    /// The first op of the instruction at `addr`; a no-op instruction defers to the one that
    /// follows (`target`).
    ///
    /// # Errors
    /// No op is found there.
    pub fn target(&self, cx: &FlowCx<'_, '_, '_>, addr: &Address) -> CoreResult<OpId> {
        self.target_in(&cx.fd.graph.ir.obank, cx.env.arch.spaces(), addr)
    }

    /// [`target`](Self::target) over the op bank and the spaces alone, for callers that hold the
    /// function in another way (`Funcdata::switch_over_jump_tables`).
    ///
    /// # Errors
    /// No op is found there.
    pub fn target_in(&self, obank: &PcodeOpBank, spaces: &AddrSpaceManager, addr: &Address) -> CoreResult<OpId> {
        let mut cur = self.visited.get(addr).map(|st| (*addr, *st));
        while let Some((a, st)) = cur {
            if !st.seqnum.addr().is_invalid() {
                if let Some(op) = obank.find_op(st.seqnum) {
                    return Ok(op);
                }
                break;
            }
            // Visit fall thru address in case of no-op
            let next = a.add(spaces, st.size as i64);
            cur = self.visited.get(&next).map(|st| (next, *st));
        }
        let mut s = format!("({},", spaces.space(addr.space).name());
        let _ = addr.print_raw(spaces, &mut s);
        s.push(')');
        Err(CoreError::low(format!("Could not find op at target address: {s}")))
    }

    /// The op that fall-through flow from `op` reaches (`fallthruOp`); `None` if there is none.
    pub(super) fn fallthru_op(&self, cx: &FlowCx<'_, '_, '_>, op: OpId) -> CoreResult<Option<OpId>> {
        let obank = &cx.fd.graph.ir.obank;
        if let Some(n) = cx.next_dead(op) {
            if !obank[n].is_instruction_start() {
                return Ok(Some(n)); // Within the same instruction
            }
        }
        // Find address of instruction containing this op
        let Some((a, st)) = self.instruction_at_or_before(&obank[op].addr()) else { return Ok(None) };
        let end = a.add(cx.env.arch.spaces(), st.size as i64);
        if end <= obank[op].addr() {
            return Ok(None);
        }
        Ok(Some(self.target(cx, &end)?))
    }

    /// The target of a relative branch (`findRelTarget`): the op if the branch is internal to its
    /// instruction, else `None` with the fall-through address of the instruction.
    ///
    /// # Errors
    /// The branch is neither internal nor to the next instruction.
    pub(super) fn find_rel_target(&self, cx: &FlowCx<'_, '_, '_>, op: OpId) -> CoreResult<(Option<OpId>, Address)> {
        let obank = &cx.fd.graph.ir.obank;
        let addr = cx.in_addr(op, 0)?;
        let id = obank[op].time().wrapping_add(addr.offset as u32);
        let seqnum = SeqNum::new(obank[op].addr(), id);
        if let Some(retop) = obank.find_op(seqnum) {
            return Ok((Some(retop), Address::invalid())); // A "properly" internal branch
        }
        // Check if the relative branch is to the next instruction
        if let Some(last) = obank.find_last_op(obank[op].addr()) {
            if obank[last].time() < id {
                // Branch is beyond the last op.  Treat as branch to next instruction.
                if let Some((a, st)) = self.instruction_at_or_before(&obank[last].addr()) {
                    let res = a.add(cx.env.arch.spaces(), st.size as i64);
                    if obank[op].addr() < res {
                        return Ok((None, res)); // res has the fallthru address
                    }
                }
            }
        }
        Err(CoreError::low(format!("Bad relative branch at instruction : {}", cx.describe(&obank[op].addr()))))
    }

    /// The op a `BRANCH` or `CBRANCH` refers to, whether a direct address or a relative offset
    /// (`branchTarget`).
    ///
    /// # Errors
    /// No target op can be found.
    pub fn branch_target(&self, cx: &FlowCx<'_, '_, '_>, op: OpId) -> CoreResult<OpId> {
        let addr = cx.in_addr(op, 0)?;
        if addr.is_constant(cx.env.arch.spaces()) {
            // This is a relative sequence number
            let (retop, res) = self.find_rel_target(cx, op)?;
            return match retop {
                Some(r) => Ok(r),
                None => self.target(cx, &res),
            };
        }
        self.target(cx, &addr) // Otherwise a normal address target
    }

    /// Replace any reference to the op being inlined or injected with the first op of the new
    /// sequence (`updateTarget`).
    pub fn update_target(&mut self, cx: &FlowCx<'_, '_, '_>, old_op: OpId, new_op: OpId) {
        let obank = &cx.fd.graph.ir.obank;
        if let Some(st) = self.visited.get_mut(&obank[old_op].addr()) {
            // Check if oldOp is a possible branch target
            if st.seqnum == obank[old_op].seq_num() {
                st.seqnum = obank[new_op].seq_num();
            }
        }
    }

    /// Register a new (non fall-through) flow target, checking it against the bounds and the
    /// instructions already seen (`newAddress`).
    fn new_address(&mut self, cx: &mut FlowCx<'_, '_, '_>, from: OpId, to: Address) -> CoreResult<()> {
        if to < self.baddr || self.eaddr < to {
            let from_addr = cx.fd.graph.ir.obank[from].addr();
            self.handle_out_of_bounds(cx, &from_addr, &to)?;
            self.unprocessed.push(to);
            return Ok(());
        }
        if self.seen_instruction(&to) {
            // If we have seen this address before
            let op = self.target(cx, &to)?;
            cx.fd.op_mark_start_basic(op);
            return Ok(());
        }
        self.addrlist.push(to);
        Ok(())
    }

    /// Delete the ops from `from` to the end of the dead list, which are known to be dead code
    /// (`deleteRemainingOps`).
    fn delete_remaining_ops(&self, cx: &mut FlowCx<'_, '_, '_>, from: Option<OpId>) -> CoreResult<()> {
        let mut cur = from;
        let mut doomed = Vec::new();
        while let Some(op) = cur {
            cur = cx.next_dead(op);
            doomed.push(op);
        }
        for op in doomed {
            cx.fd.op_destroy_raw(op)?;
        }
        Ok(())
    }

    /// Analyze the control-flow of the ops from `start` to the end of the dead list, which hold
    /// one instruction (`xrefControlFlow`).
    ///
    /// Annotates the ops that start basic blocks, makes call specifications, queues new
    /// addresses and injections. `startbasic` says whether the current op starts a basic block
    /// and persists across calls; `isfallthru` passes back whether the instruction falls
    /// through. `fc` is the call being injected, if the ops come from an injection. Returns the
    /// last op processed.
    ///
    /// # Errors
    /// Malformed flow (a relative branch to nowhere) or a failure creating a call specification.
    pub(super) fn xref_control_flow(
        &mut self,
        cx: &mut FlowCx<'_, '_, '_>,
        start: Option<OpId>,
        startbasic: &mut bool,
        isfallthru: &mut bool,
        fc: Option<CallSpecId>,
    ) -> CoreResult<Option<OpId>> {
        let mut last: Option<OpId> = None;
        *isfallthru = false;
        let mut maxtime = 0u32; // Deepest internal relative branch
        let mut cur = start;
        while let Some(op) = cur {
            cur = cx.next_dead(op);
            last = Some(op);
            if *startbasic {
                cx.fd.op_mark_start_basic(op);
                *startbasic = false;
            }
            let opc = cx.fd.graph.ir.obank[op].code();
            match opc {
                OpCode::CpuiCbranch | OpCode::CpuiBranch => {
                    let destaddr = cx.in_addr(op, 0)?;
                    if destaddr.is_constant(cx.env.arch.spaces()) {
                        let (destop, _fallthru_addr) = self.find_rel_target(cx, op)?;
                        match destop {
                            Some(d) => {
                                cx.fd.op_mark_start_basic(d); // Make sure the target op is a basic block start
                                let newtime = cx.fd.graph.ir.obank[d].time();
                                maxtime = maxtime.max(newtime);
                            }
                            None => *isfallthru = true, // Relative branch is to end of instruction
                        }
                    } else {
                        self.new_address(cx, op, destaddr)?; // Generate branch address
                    }
                    if opc == OpCode::CpuiBranch && cx.fd.graph.ir.obank[op].time() >= maxtime {
                        self.delete_remaining_ops(cx, cur)?;
                        cur = None;
                    }
                    *startbasic = true;
                }
                OpCode::CpuiBranchind => {
                    self.tablelist.push(op); // Put off trying to recover the table
                    if cx.fd.graph.ir.obank[op].time() >= maxtime {
                        self.delete_remaining_ops(cx, cur)?;
                        cur = None;
                    }
                    *startbasic = true;
                }
                OpCode::CpuiReturn => {
                    if cx.fd.graph.ir.obank[op].time() >= maxtime {
                        self.delete_remaining_ops(cx, cur)?;
                        cur = None;
                    }
                    *startbasic = true;
                }
                OpCode::CpuiCall => {
                    if self.setup_call_specs(cx, op, fc)? {
                        cur = cx.next_dead(op); // Back up one op, to pickup halt
                    }
                }
                OpCode::CpuiCallind => {
                    if self.setup_callind_specs(cx, op, fc)? {
                        cur = cx.next_dead(op); // Back up one op, to pickup halt
                    }
                }
                OpCode::CpuiCallother => {
                    let id = cx.fd.graph.ir.obank[op]
                        .input(0)
                        .map(|vn| cx.fd.graph.ir.vbank[vn].offset())
                        .ok_or_else(|| CoreError::low("CALLOTHER without a user-op id"))?;
                    let injected = cx
                        .env
                        .arch
                        .userops()
                        .op(id as u32)
                        .is_some_and(|u| matches!(u.kind(), UserOpKind::Injected { .. }));
                    if injected {
                        self.injectlist.push(Some(op));
                    }
                }
                _ => {}
            }
        }
        if *isfallthru {
            // We have seen an explicit relative branch to end of instruction
            *startbasic = true; // So we know next instruction starts a basicblock
        } else {
            // If we haven't seen a relative branch, calculate fallthru by looking at last op
            match last {
                None => *isfallthru = true, // No ops at all, mean a fallthru
                Some(op) => match cx.fd.graph.ir.obank[op].code() {
                    // If the last instruction is a branch, then no fallthru
                    OpCode::CpuiBranch | OpCode::CpuiBranchind | OpCode::CpuiReturn => {}
                    _ => *isfallthru = true, // otherwise it is a fallthru
                },
            }
        }
        Ok(last)
    }

    /// Generate p-code for one machine instruction and process the flow it reveals
    /// (`processInstruction`): the ops go to the dead list, unimplemented and undecodable
    /// instructions are handled by the options, and the visited and pending address sets are
    /// updated. Returns whether the instruction falls through.
    fn process_instruction(&mut self, cx: &mut FlowCx<'_, '_, '_>, curaddr: Address, startbasic: &mut bool) -> CoreResult<bool> {
        let mut isfallthru = true;
        if self.insn_count >= self.insn_max {
            if self.flags & ff::ERROR_TOOMANYINSTRUCTIONS != 0 {
                return Err(CoreError::low("Flow exceeded maximum allowable instructions"));
            }
            cx.artificial_halt(curaddr, of::BADINSTRUCTION)?;
            cx.fd.warning("Too many instructions -- Truncating flow here", curaddr);
            if !self.has_too_many_instructions() {
                self.flags |= ff::TOOMANYINSTRUCTIONS_PRESENT;
                cx.fd.warning_header("Exceeded maximum allowable instructions: Some flow is truncated");
            }
        }
        self.insn_count += 1;

        // The op after which the new ops will appear
        let before = cx.fd.graph.ir.obank.iter_dead().next_back();
        let flowoverride = if self.flowoverride_present {
            cx.fd.override_().flow_override(&curaddr)
        } else {
            FlowOverride::None
        };

        let step: i32 = match cx.env.arch.instruction_pcode(&curaddr) {
            Ok(ip) => {
                for raw in &ip.ops {
                    cx.fd.dump_raw_op(cx.env, raw, curaddr)?; // Generate ops for instruction
                }
                ip.length as i32
            }
            Err(InstrPcodeError::Unimplemented { length, message }) => {
                // Instruction is unimplemented
                if self.flags & ff::IGNORE_UNIMPLEMENTED != 0 {
                    if !self.has_unimplemented() {
                        self.flags |= ff::UNIMPLEMENTED_PRESENT;
                        cx.fd.warning_header("Control flow ignored unimplemented instructions");
                    }
                    length as i32
                } else if self.flags & ff::ERROR_UNIMPLEMENTED != 0 {
                    return Err(CoreError::low(format!("Instruction not implemented in pcode:\n {message}")));
                } else {
                    // Add infinite loop instruction
                    cx.artificial_halt(curaddr, of::UNIMPLEMENTED)?;
                    cx.fd.warning("Unimplemented instruction - Truncating control flow here", curaddr);
                    if !self.has_unimplemented() {
                        self.flags |= ff::UNIMPLEMENTED_PRESENT;
                        cx.fd.warning_header("Control flow encountered unimplemented instructions");
                    }
                    1 // Pretend size 1
                }
            }
            Err(InstrPcodeError::Core(e)) => return Err(e),
            Err(e @ InstrPcodeError::BadData(_)) => {
                if self.flags & ff::ERROR_BADDATA != 0 {
                    return Err(CoreError::low(e.to_string()));
                }
                self.count_bad_data(&e.to_string())?;
                // Add infinite loop instruction
                cx.artificial_halt(curaddr, of::BADINSTRUCTION)?;
                cx.fd.warning("Bad instruction - Truncating control flow here", curaddr);
                if !self.has_bad_data() {
                    self.flags |= ff::BADDATA_PRESENT;
                    cx.fd.warning_header("Control flow encountered bad instruction data");
                }
                1 // Pretend size 1
            }
        };
        let stat = self.visited.entry(curaddr).or_insert(VisitStat { seqnum: SeqNum::invalid(), size: 0 });
        stat.size = step; // Record size of instruction

        let spaces = cx.env.arch.spaces();
        let end = curaddr.add(spaces, step as i64);
        if curaddr < self.minaddr {
            self.minaddr = curaddr; // Update minimum and maximum address
        }
        if self.maxaddr < end {
            self.maxaddr = end; // Keep track of biggest and smallest address
        }

        let obank = &cx.fd.graph.ir.obank;
        let first = match before {
            Some(b) => obank.chain_next(b, Chain::Insert),
            None => obank.first_dead(),
        };
        if let Some(first) = first {
            let seq = obank[first].seq_num();
            if let Some(st) = self.visited.get_mut(&curaddr) {
                st.seqnum = seq;
            }
            cx.fd.op_mark_start_instruction(first); // Mark the first op in the instruction
            if flowoverride != FlowOverride::None {
                cx.fd.override_flow(cx.env, curaddr, flowoverride)?;
            }
            self.xref_control_flow(cx, Some(first), startbasic, &mut isfallthru, None)?;
        }
        if isfallthru {
            self.addrlist.push(end);
        }
        Ok(isfallthru)
    }

    /// From the address at the top of `addrlist`, find how far fall-through instructions can be
    /// followed before something already seen is hit (`setFallthruBound`). Returns that bound,
    /// or `None` (the address is dropped) if the address was already visited.
    fn set_fallthru_bound(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<Option<Address>> {
        let addr = *self.addrlist.last().ok_or_else(|| CoreError::low("No address to follow"))?;
        if let Some((k, st)) = self.instruction_at_or_before(&addr) {
            if addr == k {
                // If we have already visited this address
                let op = self.target(cx, &addr)?; // But make sure the address
                cx.fd.op_mark_start_basic(op); // starts a basic block
                self.addrlist.pop(); // Throw it away
                return Ok(None);
            }
            if addr < k.add(cx.env.arch.spaces(), st.size as i64) {
                self.reinterpreted(cx, &addr)?;
            }
        }
        // Whats the maximum distance we can go
        let bound = self
            .visited
            .range((Bound::Excluded(addr), Bound::Unbounded))
            .next()
            .map_or(self.eaddr, |(k, _)| *k);
        Ok(Some(bound))
    }

    /// Process the address at the top of `addrlist`: generate p-code for instructions starting
    /// there until one no longer falls through or something already seen is reached
    /// (`fallthru`).
    fn fallthru(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        let Some(mut bound) = self.set_fallthru_bound(cx)? else { return Ok(()) };
        let mut startbasic = true;
        loop {
            let curaddr = self.addrlist.pop().ok_or_else(|| CoreError::low("No address to follow"))?;
            if !self.process_instruction(cx, curaddr, &mut startbasic)? {
                break;
            }
            let Some(&back) = self.addrlist.last() else { break };
            if bound <= back {
                if bound == self.eaddr {
                    let e = self.eaddr;
                    self.handle_out_of_bounds(cx, &e, &back)?;
                    self.unprocessed.push(back);
                    self.addrlist.pop();
                    return Ok(());
                }
                if bound == back {
                    // Hit the bound exactly
                    if startbasic {
                        let op = self.target(cx, &back)?;
                        cx.fd.op_mark_start_basic(op);
                    }
                    self.addrlist.pop();
                    break;
                }
                match self.set_fallthru_bound(cx)? {
                    Some(b) => bound = b, // Reset bound
                    None => return Ok(()),
                }
            }
        }
        Ok(())
    }

    /// Generate a warning or fail for flow that leaves the bounds (`handleOutOfBounds`).
    fn handle_out_of_bounds(&mut self, cx: &mut FlowCx<'_, '_, '_>, fromaddr: &Address, toaddr: &Address) -> CoreResult<()> {
        if self.flags & ff::IGNORE_OUTOFBOUNDS != 0 {
            return Ok(());
        }
        let spaces = cx.env.arch.spaces();
        let mut msg = String::from("Function flow out of bounds: ");
        msg.push(fromaddr.shortcut(spaces));
        let _ = fromaddr.print_raw(spaces, &mut msg);
        msg.push_str(" flows to ");
        msg.push(toaddr.shortcut(spaces));
        let _ = toaddr.print_raw(spaces, &mut msg);
        if self.flags & ff::ERROR_OUTOFBOUNDS != 0 {
            return Err(CoreError::low(msg));
        }
        cx.fd.warning(&msg, *toaddr);
        if !self.has_out_of_bounds() {
            self.flags |= ff::OUTOFBOUNDS_PRESENT;
            cx.fd.warning_header("Function flows out of bounds");
        }
        Ok(())
    }

    /// Count a bad instruction, failing when there are too many (`countBadData`).
    fn count_bad_data(&mut self, err_msg: &str) -> CoreResult<()> {
        if self.baddata_count >= self.max_baddata {
            return Err(CoreError::low(format!("Bad instruction count exceeded:\n    ...\n    {err_msg}")));
        }
        self.baddata_count += 1;
        Ok(())
    }

    /// Flow reached bytes that were already interpreted as the inside of an instruction
    /// (`reinterpreted`): a warning, or a failure with `error_reinterpreted`.
    fn reinterpreted(&mut self, cx: &mut FlowCx<'_, '_, '_>, addr: &Address) -> CoreResult<()> {
        let Some((addr2, _)) = self.instruction_at_or_before(addr) else { return Ok(()) }; // Should never happen
        let s = format!("Instruction at {} overlaps instruction at {}\n", cx.describe(addr), cx.describe(&addr2));
        if self.flags & ff::ERROR_REINTERPRETED != 0 {
            return Err(CoreError::low(s));
        }
        self.count_bad_data(&s)?;
        if self.flags & ff::REINTERPRETED_PRESENT == 0 {
            self.flags |= ff::REINTERPRETED_PRESENT;
            cx.fd.warning_header(&s);
        }
        Ok(())
    }

    /// Generate the raw control-flow from the function's base address (`generateOps`).
    ///
    /// Every indirect jump found has its jump table recovered, with the partial functions of
    /// `cx.jump_root`, or is treated as a call (`recover_jump_tables`).
    ///
    /// # Errors
    /// Flow that the options make an error, or malformed p-code.
    pub fn generate_ops(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        let mut notreached: Vec<OpId> = Vec::new(); // indirect ops that are not reachable
        self.clear_properties();
        self.addrlist.push(cx.fd.address());
        while !self.addrlist.is_empty() {
            // Recovering as much as possible except jumptables
            self.fallthru(cx)?;
        }
        if self.has_inject() {
            self.inject_pcode(cx)?;
        }
        loop {
            while !self.tablelist.is_empty() {
                // For each jumptable found
                let new_tables = self.recover_jump_tables(cx, &mut notreached)?;
                self.tablelist.clear();
                for idx in new_tables.into_iter().flatten() {
                    let Some(jt) = cx.fd.jump_table(idx) else { continue };
                    let Some(indop) = jt.indirect_op() else { continue };
                    let dests: Vec<Address> = (0..jt.num_entries()).map(|i| jt.address_by_index(i)).collect();
                    for dest in dests {
                        self.new_address(cx, indop, dest)?;
                    }
                    while !self.addrlist.is_empty() {
                        // Try to fill in as much more as possible
                        self.fallthru(cx)?;
                    }
                }
            }

            self.check_contained_call(cx)?; // Check for PIC constructions
            self.check_multistage_jumptables(cx);
            self.tablelist.append(&mut notreached);
            if self.has_inject() {
                self.inject_pcode(cx)?;
            }
            if self.tablelist.is_empty() {
                break; // Inlining or multistage may have added new indirect branches
            }
        }
        Ok(())
    }
}
