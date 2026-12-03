//! The [`PcodeOp`] value (`op.hh` / `op.cc`, class `PcodeOp`).
//!
//! A p-code op is a node of the data-flow graph: an op-code, up to one output varnode and an
//! ordered list of input varnodes. Ops live in a [`PcodeOpBank`](super::op_bank::PcodeOpBank) and
//! are referred to by [`OpId`]; varnodes are referred to by [`VarnodeId`].
//!
//! # What is not on `PcodeOp` itself
//!
//! * Everything that must look at *other* ops (`nextOp`, `previousOp`, `target`, `compareOrder`,
//!   `isMoveable`) is a method of [`PcodeOpBank`](super::op_bank::PcodeOpBank) taking the `OpId`.
//! * `getOpcode()` (the `TypeOp *`) is not stored. The op stores its [`OpCode`]; D6b's per-op-code
//!   `TypeOp` table is looked up by it. Printing (`printRaw`, `printDebug`), `encode` and
//!   `outputTypeLocal`/`inputTypeLocal` need that table and are D6b's.
//! * `setCopyImmed`/`hasCopyImmed` read and write a flag on the *predecessor block* (D7).
//! * `collapseConstantSymbol` needs the symbol machinery (D11).

use crate::decompiler::core::address::{
    calc_mask, coveringmask, leastsigbit_set, mostsigbit_set, pcode_left, pcode_right, popcount,
    sign_extend_sized, Address, SeqNum,
};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{BlockId, OpId, VarnodeId};
use super::op_flags::{op_addl_flags as af, op_flags as of, opcode_flags};
use super::varnode::Varnode;
use super::varnode_bank::VarnodeBank;

/// Which of the three intrusive lists an op can sit in a link position of.
///
/// C++ `PcodeOp` holds three `list<PcodeOp *>::iterator`s: `basiciter` (position in the owning
/// basic block), `insertiter` (position in the bank's alive or dead list) and `codeiter`
/// (position in a per-op-code list). They become three prev/next link pairs inside the op, so a
/// position is just an [`OpId`] and splicing is O(1), as with a C++ `std::list`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chain {
    /// The op list of a basic block (`basiciter`). Owned by the block (D7).
    Basic = 0,
    /// The bank's alive or dead list (`insertiter`).
    Insert = 1,
    /// The bank's per-op-code list for `STORE`/`LOAD`/`RETURN`/`CALLOTHER` (`codeiter`).
    Code = 2,
}

/// One prev/next pair of an intrusive list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Link {
    pub(super) prev: Option<OpId>,
    pub(super) next: Option<OpId>,
}

/// What the op code needs to know of the flow-block graph (`FlowBlock`/`BlockBasic`), which is
/// ported after the op arena (D7). A block is addressed by [`BlockId`].
///
/// Implementers: `Funcdata`'s block arena; [`NoBlocks`] for graphs that have no blocks yet.
pub trait BlockOps {
    /// The block's index (`FlowBlock::getIndex`). Blocks are renumbered as the graph is edited,
    /// which is why the op does not cache it.
    fn block_index(&self, blk: BlockId) -> i32;
    /// Number of outgoing edges (`FlowBlock::sizeOut`).
    fn size_out(&self, blk: BlockId) -> usize;
    /// The `i`-th out-block (`FlowBlock::getOut(i)`).
    fn out_block(&self, blk: BlockId, i: usize) -> BlockId;
    /// The first op of the block (`*BlockBasic::beginOp()`), or `None` when the block is empty.
    fn first_op(&self, blk: BlockId) -> Option<OpId>;
    /// Is the `slot`-th in-edge a loop edge (`FlowBlock::isLoopIn`)?
    fn is_loop_in(&self, blk: BlockId, slot: usize) -> bool;
    /// The nearest common dominator of two blocks (`FlowBlock::findCommonBlock`), or `None`.
    fn find_common_block(&self, a: BlockId, b: BlockId) -> Option<BlockId>;
}

/// A [`BlockOps`] for a graph with no blocks: every op is unattached. Block indexes read as `-1`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoBlocks;

impl BlockOps for NoBlocks {
    fn block_index(&self, _blk: BlockId) -> i32 {
        -1
    }
    fn size_out(&self, _blk: BlockId) -> usize {
        0
    }
    fn out_block(&self, blk: BlockId, _i: usize) -> BlockId {
        blk
    }
    fn first_op(&self, _blk: BlockId) -> Option<OpId> {
        None
    }
    fn is_loop_in(&self, _blk: BlockId, _slot: usize) -> bool {
        false
    }
    fn find_common_block(&self, _a: BlockId, _b: BlockId) -> Option<BlockId> {
        None
    }
}

/// The lowest level operation of the p-code language (`PcodeOp`).
///
/// Identity-bearing state (the op-code, the sequence number key, the list links) changes only
/// through [`PcodeOpBank`](super::op_bank::PcodeOpBank); the attribute flags have public setters,
/// as the C++ `friend class Funcdata` does.
#[derive(Clone, Debug)]
pub struct PcodeOp {
    opcode: OpCode,
    flags: u32,
    addl: u32,
    start: SeqNum,
    parent: Option<BlockId>,
    output: Option<VarnodeId>,
    inrefs: Vec<Option<VarnodeId>>,
    /// Decoded target of the `iop` constant in input 1 (see `OpView::indirect_target`).
    iop_target: Option<OpId>,
    links: [Link; 3],
    retired: bool,
}

impl PcodeOp {
    /// Construct an unattached op with `s` empty input slots (`PcodeOp(s, sq)`). It starts life
    /// with no op-code ([`OpCode::DoNotUseMeIAmEnumElementZero`], the "null `TypeOp`").
    pub(super) fn new(s: usize, sq: SeqNum) -> PcodeOp {
        PcodeOp {
            opcode: OpCode::DoNotUseMeIAmEnumElementZero,
            flags: 0,
            addl: 0,
            start: sq,
            parent: None,
            output: None,
            inrefs: vec![None; s],
            iop_target: None,
            links: [Link::default(); 3],
            retired: false,
        }
    }

    pub(super) fn link(&self, c: Chain) -> &Link {
        &self.links[c as usize]
    }

    pub(super) fn link_mut(&mut self, c: Chain) -> &mut Link {
        &mut self.links[c as usize]
    }

    pub(super) fn set_retired(&mut self) {
        self.retired = true;
    }

    /// Has the op been destroyed (`PcodeOpBank::destroy` moved it to `deadandgone`)? A retired op
    /// stays in the arena so stale ids keep resolving, as C++ keeps the object alive.
    pub fn is_retired(&self) -> bool {
        self.retired
    }

    /// Has an op-code been assigned yet (C++ `opcode != 0`)?
    pub fn has_opcode(&self) -> bool {
        self.opcode != OpCode::DoNotUseMeIAmEnumElementZero
    }

    /// Set the op-code and the flags derived from it (`setOpcode`). The bank's `change_opcode` is
    /// the public entry point because it must also move the op between op-code lists.
    pub(super) fn set_opcode(&mut self, opc: OpCode) {
        self.flags &= !of::OPCODE_DERIVED;
        self.opcode = opc;
        self.flags |= opcode_flags(opc);
    }

    // ---- structure -----------------------------------------------------------------------

    /// The op-code (`code`).
    pub fn code(&self) -> OpCode {
        self.opcode
    }
    /// Number of input slots (`numInput`).
    pub fn num_input(&self) -> usize {
        self.inrefs.len()
    }
    /// The output varnode (`getOut`).
    pub fn output(&self) -> Option<VarnodeId> {
        self.output
    }
    /// The varnode in an input slot (`getIn`); `None` for a cleared slot.
    ///
    /// # Panics
    /// If `slot` is out of range.
    pub fn input(&self, slot: usize) -> Option<VarnodeId> {
        self.inrefs[slot]
    }
    /// All input slots in order.
    pub fn inputs(&self) -> &[Option<VarnodeId>] {
        &self.inrefs
    }
    /// The parent basic block (`getParent`).
    pub fn parent(&self) -> Option<BlockId> {
        self.parent
    }
    /// The instruction address (`getAddr`).
    pub fn addr(&self) -> Address {
        self.start.addr()
    }
    /// The creation time (`getTime`).
    pub fn time(&self) -> u32 {
        self.start.time()
    }
    /// The sequence number (`getSeqNum`).
    pub fn seq_num(&self) -> SeqNum {
        self.start
    }
    /// The op's order within its basic block (`getSeqNum().getOrder()`).
    pub fn order(&self) -> u32 {
        self.start.order()
    }
    /// The first input slot holding `vn` (`getSlot`).
    pub fn get_slot(&self, vn: VarnodeId) -> Option<usize> {
        self.inrefs.iter().position(|&i| i == Some(vn))
    }

    /// Find the slot for a varnode that may occupy several input slots (`getRepeatSlot`).
    ///
    /// `descend_pos` is the index, within `vn`'s descendant list, of the entry that produced this
    /// op (the C++ descendant iterator). Every slot holding `vn` is produced exactly once over a
    /// walk of that list. `first_slot` is the first instance of `vn` in the input list.
    pub fn get_repeat_slot(
        &self,
        this: OpId,
        vn: VarnodeId,
        first_slot: usize,
        descend_pos: usize,
        vbank: &VarnodeBank,
    ) -> Option<usize> {
        let count = 1 + vbank[vn].descend()[..descend_pos].iter().filter(|&&o| o == this).count();
        if count == 1 {
            return Some(first_slot);
        }
        let mut recount = 1;
        for i in first_slot + 1..self.inrefs.len() {
            if self.inrefs[i] == Some(vn) {
                recount += 1;
                if recount == count {
                    return Some(i);
                }
            }
        }
        None
    }

    // ---- low-level mutation (the `friend class Funcdata` surface) ------------------------------

    /// Set the output varnode, leaving the varnode untouched (`setOutput`).
    pub(crate) fn set_output(&mut self, vn: Option<VarnodeId>) {
        self.output = vn;
    }
    /// Clear one input slot to `None` (`clearInput`).
    pub(crate) fn clear_input(&mut self, slot: usize) {
        self.inrefs[slot] = None;
    }
    /// Set one input slot, leaving the varnode untouched (`setInput`).
    pub(crate) fn set_input(&mut self, vn: VarnodeId, slot: usize) {
        self.inrefs[slot] = Some(vn);
    }
    /// Give the op exactly `num` input slots, all cleared (`setNumInputs`).
    pub(crate) fn set_num_inputs(&mut self, num: usize) {
        self.inrefs.clear();
        self.inrefs.resize(num, None);
    }
    /// Remove one input slot, shifting later slots down (`removeInput`).
    pub(crate) fn remove_input(&mut self, slot: usize) {
        self.inrefs.remove(slot);
    }
    /// Insert an empty input slot before `slot` (`insertInput`).
    pub(crate) fn insert_input(&mut self, slot: usize) {
        self.inrefs.insert(slot, None);
    }
    /// Swap two input slots without touching varnodes (the body of `opSwapInput`).
    pub(crate) fn swap_inputs(&mut self, slot1: usize, slot2: usize) {
        self.inrefs.swap(slot1, slot2);
    }
    /// Set the parent basic block (`setParent`). The block owns the op's [`Chain::Basic`] links.
    pub fn set_parent(&mut self, p: Option<BlockId>) {
        self.parent = p;
    }
    /// Set the op's order within its instruction's ops / block (`setOrder`).
    pub fn set_order(&mut self, ord: u32) {
        self.start.set_order(ord);
    }
    pub(super) fn set_iop_target(&mut self, t: Option<OpId>) {
        self.iop_target = t;
    }
    pub(super) fn iop_target(&self) -> Option<OpId> {
        self.iop_target
    }

    // ---- flags ---------------------------------------------------------------------------

    /// All the boolean attributes (`flags`).
    pub fn flags(&self) -> u32 {
        self.flags
    }
    /// The additional boolean attributes (`addlflags`).
    pub fn addl_flags(&self) -> u32 {
        self.addl
    }
    /// Set attribute bits (`setFlag`).
    pub fn set_flag(&mut self, fl: u32) {
        self.flags |= fl;
    }
    /// Clear attribute bits (`clearFlag`).
    pub fn clear_flag(&mut self, fl: u32) {
        self.flags &= !fl;
    }
    /// Flip attribute bits (`flipFlag`).
    pub fn flip_flag(&mut self, fl: u32) {
        self.flags ^= fl;
    }
    /// Set additional attribute bits (`setAdditionalFlag`).
    pub fn set_additional_flag(&mut self, fl: u32) {
        self.addl |= fl;
    }
    /// Clear additional attribute bits (`clearAdditionalFlag`).
    pub fn clear_additional_flag(&mut self, fl: u32) {
        self.addl &= !fl;
    }
    /// The evaluation type: `UNARY`, `BINARY`, `SPECIAL`, `TERNARY` or a combination
    /// (`getEvalType`).
    pub fn eval_type(&self) -> u32 {
        self.flags & of::EVAL_TYPE
    }
    /// The halt type, which indicates unusual halting control flow (`getHaltType`).
    pub fn halt_type(&self) -> u32 {
        self.flags & of::HALT_TYPE
    }
    /// Is the op dead (`isDead`)?
    pub fn is_dead(&self) -> bool {
        self.flags & of::DEAD != 0
    }
    /// Does the op have an output (`isAssignment`)?
    pub fn is_assignment(&self) -> bool {
        self.output.is_some()
    }
    /// Does the op have call semantics (`isCall`)?
    pub fn is_call(&self) -> bool {
        self.flags & of::CALL != 0
    }
    /// A call without a full specification (`isCallWithoutSpec`).
    pub fn is_call_without_spec(&self) -> bool {
        self.flags & (of::CALL | of::HAS_CALLSPEC) == of::CALL
    }
    /// A special SSA-form op (`isMarker`).
    pub fn is_marker(&self) -> bool {
        self.flags & of::MARKER != 0
    }
    /// Does the op create its output indirectly (`isIndirectCreation`)?
    pub fn is_indirect_creation(&self) -> bool {
        self.flags & of::INDIRECT_CREATION != 0
    }
    /// Is this `INDIRECT` caused by a `STORE` (`isIndirectStore`)?
    pub fn is_indirect_store(&self) -> bool {
        self.flags & of::INDIRECT_STORE != 0
    }
    /// Not directly represented in C output (`notPrinted`).
    pub fn not_printed(&self) -> bool {
        self.flags & (of::MARKER | of::NONPRINTING | of::NORETURN) != 0
    }
    /// Does the op produce a boolean output (`isBoolOutput`)?
    pub fn is_bool_output(&self) -> bool {
        self.flags & of::BOOLOUTPUT != 0
    }
    /// Is the op a branch (`isBranch`)?
    pub fn is_branch(&self) -> bool {
        self.flags & of::BRANCH != 0
    }
    /// Is the op a call or branch (`isCallOrBranch`)?
    pub fn is_call_or_branch(&self) -> bool {
        self.flags & (of::BRANCH | of::CALL) != 0
    }
    /// Does the op break fall-through flow (`isFlowBreak`)?
    pub fn is_flow_break(&self) -> bool {
        self.flags & (of::BRANCH | of::RETURNS) != 0
    }
    /// Does the op flip the true/false meaning of its branching (`isBooleanFlip`)?
    pub fn is_boolean_flip(&self) -> bool {
        self.flags & of::BOOLEAN_FLIP != 0
    }
    /// Is the fall-through taken when the boolean input is true (`isFallthruTrue`)?
    pub fn is_fallthru_true(&self) -> bool {
        self.flags & of::FALLTHRU_TRUE != 0
    }
    /// Is the first input a code reference (`isCodeRef`)?
    pub fn is_code_ref(&self) -> bool {
        self.flags & of::CODEREF != 0
    }
    /// Does the op start an instruction (`isInstructionStart`)?
    pub fn is_instruction_start(&self) -> bool {
        self.flags & of::STARTMARK != 0
    }
    /// Does the op start a basic block (`isBlockStart`)?
    pub fn is_block_start(&self) -> bool {
        self.flags & of::STARTBASIC != 0
    }
    /// Has the current action modified the op (`isModified`)?
    pub fn is_modified(&self) -> bool {
        self.addl & af::MODIFIED != 0
    }
    /// Is the op marked (`isMark`)?
    pub fn is_mark(&self) -> bool {
        self.flags & of::MARK != 0
    }
    /// Mark the op (`setMark`).
    pub fn set_mark(&mut self) {
        self.flags |= of::MARK;
    }
    /// Clear the mark (`clearMark`).
    pub fn clear_mark(&mut self) {
        self.flags &= !of::MARK;
    }
    /// Has a warning been generated for the op (`isWarning`)?
    pub fn is_warning(&self) -> bool {
        self.addl & af::WARNING != 0
    }
    /// Does the op cause an `INDIRECT` (`isIndirectSource`)?
    pub fn is_indirect_source(&self) -> bool {
        self.flags & of::INDIRECT_SOURCE != 0
    }
    /// Mark the op as the source of an `INDIRECT` (`setIndirectSource`).
    pub fn set_indirect_source(&mut self) {
        self.flags |= of::INDIRECT_SOURCE;
    }
    /// Clear the `INDIRECT` source flag (`clearIndirectSource`).
    pub fn clear_indirect_source(&mut self) {
        self.flags &= !of::INDIRECT_SOURCE;
    }
    /// Does the op consume or produce pointers (`isPtrFlow`)?
    pub fn is_ptr_flow(&self) -> bool {
        self.flags & of::PTRFLOW != 0
    }
    /// Mark the op as consuming/producing pointers (`setPtrFlow`).
    pub fn set_ptr_flow(&mut self) {
        self.flags |= of::PTRFLOW;
    }
    /// Does the op do special data-type propagation (`doesSpecialPropagation`)?
    pub fn does_special_propagation(&self) -> bool {
        self.addl & af::SPECIAL_PROP != 0
    }
    /// Does the op need special printing (`doesSpecialPrinting`)?
    pub fn does_special_printing(&self) -> bool {
        self.addl & af::SPECIAL_PRINT != 0
    }
    /// Is this `COPY` incidental (`isIncidentalCopy`)?
    pub fn is_incidental_copy(&self) -> bool {
        self.addl & af::INCIDENTAL_COPY != 0
    }
    /// Is the output a 1-bit boolean (`isCalculatedBool`)? True for ops flagged `calculated_bool`
    /// or `booloutput`.
    pub fn is_calculated_bool(&self) -> bool {
        self.flags & (of::CALCULATED_BOOL | of::BOOLOUTPUT) != 0
    }
    /// Have we already examined this constant-pool op (`isCpoolTransformed`)?
    pub fn is_cpool_transformed(&self) -> bool {
        self.addl & af::IS_CPOOL_TRANSFORMED != 0
    }
    /// Is data-type propagation from below stopped (`stopsTypePropagation`)?
    pub fn stops_type_propagation(&self) -> bool {
        self.addl & af::STOP_TYPE_PROPAGATION != 0
    }
    /// Stop data-type propagation from below (`setStopTypePropagation`).
    pub fn set_stop_type_propagation(&mut self) {
        self.addl |= af::STOP_TYPE_PROPAGATION;
    }
    /// Allow data-type propagation from below (`clearStopTypePropagation`).
    pub fn clear_stop_type_propagation(&mut self) {
        self.addl &= !af::STOP_TYPE_PROPAGATION;
    }
    /// Must the output not be removed as dead code (`holdOutput`)?
    pub fn hold_output(&self) -> bool {
        self.addl & af::HOLD_OUTPUT != 0
    }
    /// Prevent the output from being removed as dead code (`setHoldOutput`).
    pub fn set_hold_output(&mut self) {
        self.addl |= af::HOLD_OUTPUT;
    }
    /// Is the output the root of a `CONCAT` tree (`isPartialRoot`)?
    pub fn is_partial_root(&self) -> bool {
        self.addl & af::CONCAT_ROOT != 0
    }
    /// Mark the output as the root of a `CONCAT` tree (`setPartialRoot`).
    pub fn set_partial_root(&mut self) {
        self.addl |= af::CONCAT_ROOT;
    }
    /// Is this a *return form* `COPY` (`isReturnCopy`)?
    pub fn is_return_copy(&self) -> bool {
        self.flags & of::RETURN_COPY != 0
    }
    /// Is collapse of this `INDIRECT` forbidden (`noIndirectCollapse`)?
    pub fn no_indirect_collapse(&self) -> bool {
        self.addl & af::NO_INDIRECT_COLLAPSE != 0
    }
    /// Forbid collapse of this `INDIRECT` (`setNoIndirectCollapse`).
    pub fn set_no_indirect_collapse(&mut self) {
        self.addl |= af::NO_INDIRECT_COLLAPSE;
    }
    /// Has the alias information for this op been updated (`hasAliasUpdate`)?
    pub fn has_alias_update(&self) -> bool {
        self.addl & af::STORE_ALIASUPDATE != 0
    }
    /// Mark that there is new alias information for this op (`setAliasUpdate`).
    pub fn set_alias_update(&mut self) {
        self.addl |= af::STORE_ALIASUPDATE;
    }
    /// Is this an `INT_MULT` by the constant -1 (`verifyMultNegOne`)?
    pub fn verify_mult_neg_one(&self, vbank: &VarnodeBank) -> bool {
        if self.code() != OpCode::CpuiIntMult {
            return false;
        }
        let Some(in1) = self.input(1) else { return false };
        let in1 = &vbank[in1];
        in1.is_constant() && in1.offset() == calc_mask(in1.size())
    }
    /// Is the `STORE` location supposed to be unmapped (`isStoreUnmapped`)?
    pub fn is_store_unmapped(&self) -> bool {
        self.addl & af::STORE_UNMAPPED != 0
    }
    /// Mark that the `STORE` location should be unmapped (`setStoreUnmapped`).
    pub fn set_store_unmapped(&mut self) {
        self.addl |= af::STORE_UNMAPPED;
    }
    /// Does the op `LOAD` or `STORE` through a dynamic spacebase pointer (`usesSpacebasePtr`)?
    pub fn uses_spacebase_ptr(&self) -> bool {
        self.flags & of::SPACEBASE_PTR != 0
    }
    /// Do the inputs commute (`isCommutative`)?
    pub fn is_commutative(&self) -> bool {
        self.flags & of::COMMUTATIVE != 0
    }

    // ---- value-level queries -------------------------------------------------------------

    /// Can the op be collapsed to a `COPY` of a constant: an assignment, all of whose inputs are
    /// constants, that is not flagged `nocollapse` (`isCollapsible`)?
    pub fn is_collapsible(&self, vbank: &VarnodeBank) -> bool {
        if self.flags & of::NOCOLLAPSE != 0 {
            return false;
        }
        let Some(out) = self.output else {
            return false;
        };
        if self.inrefs.is_empty() {
            return false;
        }
        for i in &self.inrefs {
            match i {
                Some(vn) if vbank[*vn].is_constant() => {}
                _ => return false,
            }
        }
        vbank[out].size() <= 8
    }

    /// A hash of the output size, the op-code and the identity of each input, suitable for
    /// finding common subexpressions (`getCseHash`). Zero when the op is not CSE-hashable.
    ///
    /// Constants hash by value; other varnodes by creation index (C++ hashes the pointer).
    pub fn get_cse_hash(&self, vbank: &VarnodeBank) -> u32 {
        if self.eval_type() & (of::UNARY | of::BINARY) == 0 {
            return 0;
        }
        if self.code() == OpCode::CpuiCopy {
            return 0; // Let copy propagation deal with this
        }
        let out = self.output.expect("CSE-hashable op has an output");
        let mut hash = ((vbank[out].size() as u32) << 8) | (self.code() as u32);
        for i in &self.inrefs {
            let vn = &vbank[i.expect("CSE-hashable op has all inputs")];
            hash = hash.rotate_left(8);
            if vn.is_constant() {
                hash ^= vn.offset() as u32;
            } else {
                hash ^= vn.create_index();
            }
        }
        hash
    }

    /// Do the two ops represent a common subexpression: the full test behind
    /// [`get_cse_hash`](Self::get_cse_hash) (`isCseMatch`)?
    pub fn is_cse_match(&self, op: &PcodeOp, vbank: &VarnodeBank) -> bool {
        if self.eval_type() & (of::UNARY | of::BINARY) == 0 {
            return false;
        }
        if op.eval_type() & (of::UNARY | of::BINARY) == 0 {
            return false;
        }
        let (Some(o1), Some(o2)) = (self.output, op.output) else {
            return false;
        };
        if vbank[o1].size() != vbank[o2].size() {
            return false;
        }
        if self.code() != op.code() {
            return false;
        }
        if self.code() == OpCode::CpuiCopy {
            return false; // Let copy propagation deal with this
        }
        if self.inrefs.len() != op.inrefs.len() {
            return false;
        }
        for (a, b) in self.inrefs.iter().zip(&op.inrefs) {
            if a == b {
                continue;
            }
            if let (Some(a), Some(b)) = (a, b) {
                let (v1, v2): (&Varnode, &Varnode) = (&vbank[*a], &vbank[*b]);
                if v1.is_constant() && v2.is_constant() && v1.offset() == v2.offset() {
                    continue;
                }
            }
            return false;
        }
        true
    }

    /// Compute the constant output of the op given that all its inputs are constants
    /// (`collapse`). `has_symbol` reports whether a varnode carries symbol information (the
    /// `getSymbolEntry() != 0` test, D11); the second member of the result is `markedInput`: some
    /// input did.
    ///
    /// # Errors
    /// The op is not unary or binary (`Invalid constant collapse`), or the evaluation fails.
    pub fn collapse(
        &self,
        vbank: &VarnodeBank,
        behave: &OpBehavior,
        has_symbol: impl Fn(VarnodeId) -> bool,
    ) -> CoreResult<(u64, bool)> {
        let in0 = self.inrefs[0].expect("collapse needs input 0");
        let out = self.output.expect("collapse needs an output");
        let mut marked = has_symbol(in0);
        let vn0 = &vbank[in0];
        let res = match self.eval_type() {
            of::UNARY => behave.evaluate_unary(vbank[out].size(), vn0.size(), vn0.offset())?,
            of::BINARY => {
                let in1 = self.inrefs[1].expect("binary op has input 1");
                if has_symbol(in1) {
                    marked = true;
                }
                behave.evaluate_binary(
                    vbank[out].size(),
                    vn0.size(),
                    vn0.offset(),
                    vbank[in1].offset(),
                )?
            }
            _ => return Err(CoreError::low("Invalid constant collapse")),
        };
        Ok((res, marked))
    }

    /// Execute the op on the given input values (`executeSimple`). `Ok(None)` is the C++
    /// `evalError == true` outcome (an `EvaluationError` while evaluating).
    ///
    /// # Errors
    /// The op is not unary, binary or ternary.
    pub fn execute_simple(
        &self,
        vbank: &VarnodeBank,
        behave: &OpBehavior,
        input: &[u64],
    ) -> CoreResult<Option<u64>> {
        let out = vbank[self.output.expect("execute_simple needs an output")].size();
        let sizein = |i: usize| vbank[self.inrefs[i].expect("input present")].size();
        let res = match self.eval_type() {
            of::UNARY => behave.evaluate_unary(out, sizein(0), input[0]),
            of::BINARY => behave.evaluate_binary(out, sizein(0), input[0], input[1]),
            of::TERNARY => behave.evaluate_ternary(out, sizein(0), input[0], input[1], input[2]),
            _ => {
                return Err(CoreError::low(format!(
                    "Cannot perform simple execution of {}",
                    self.code().name().unwrap_or("?")
                )))
            }
        };
        Ok(res.ok())
    }

    /// The bits of the output that are not guaranteed to be zero, assuming the inputs' masks are
    /// current (`getNZMaskLocal`). `cliploop` leaves out `MULTIEQUAL` inputs on loop edges.
    ///
    /// # Panics
    /// If the op has no output or a needed input is cleared.
    pub fn get_nz_mask_local(
        &self,
        vbank: &VarnodeBank,
        blocks: &impl BlockOps,
        cliploop: bool,
    ) -> u64 {
        use OpCode::*;
        let size = vbank[self.output.expect("nz mask needs an output")].size();
        let fullmask = calc_mask(size);
        let vin = |i: usize| &vbank[self.inrefs[i].expect("input present")];
        let resmask: u64;
        match self.opcode {
            CpuiIntEqual | CpuiIntNotequal | CpuiIntSless | CpuiIntSlessequal | CpuiIntLess
            | CpuiIntLessequal | CpuiIntCarry | CpuiIntScarry | CpuiIntSborrow | CpuiBoolNegate
            | CpuiBoolXor | CpuiBoolAnd | CpuiBoolOr | CpuiFloatEqual | CpuiFloatNotequal
            | CpuiFloatLess | CpuiFloatLessequal | CpuiFloatNan => resmask = 1,
            CpuiCopy | CpuiIntZext => resmask = vin(0).nz_mask(),
            CpuiIntSext => {
                resmask = sign_extend_sized(vin(0).nz_mask(), vin(0).size(), size);
            }
            CpuiIntXor | CpuiIntOr => {
                let mut r = vin(0).nz_mask();
                if r != fullmask {
                    r |= vin(1).nz_mask();
                }
                resmask = r;
            }
            CpuiIntAnd => {
                let mut r = vin(0).nz_mask();
                if r != 0 {
                    r &= vin(1).nz_mask();
                }
                resmask = r;
            }
            CpuiIntLeft => {
                if !vin(1).is_constant() {
                    resmask = fullmask;
                } else {
                    let sa = vin(1).offset() as i32;
                    resmask = pcode_left(vin(0).nz_mask(), sa) & fullmask;
                }
            }
            CpuiIntRight => {
                if !vin(1).is_constant() {
                    resmask = fullmask;
                } else {
                    let sz1 = vin(0).size();
                    let sa = vin(1).offset() as i32;
                    let mut r = pcode_right(vin(0).nz_mask(), sa);
                    if sz1 > 8 {
                        // r did not hold the most significant bits of the mask
                        if sa >= 8 * sz1 {
                            r = 0;
                        } else if sa >= 64 {
                            // Full mask shifted over 8 * sizeof(uintb)
                            r = calc_mask(sz1 - 8);
                            // Shift over the remaining portion of sa
                            r >>= (sa - 64) as u32;
                        } else {
                            // Fill in one bits from the part of the mask not originally calculated
                            let tmp: u64 = u64::MAX;
                            r |= tmp.wrapping_shl((64 - sa) as u32);
                        }
                    }
                    resmask = r;
                }
            }
            CpuiIntSright => {
                if !vin(1).is_constant() || size > 8 {
                    resmask = fullmask;
                } else {
                    let sa = vin(1).offset() as i32;
                    let mut r = vin(0).nz_mask();
                    if r & (fullmask ^ (fullmask >> 1)) == 0 {
                        // We know the sign bit is zero: same as INT_RIGHT
                        r = pcode_right(r, sa);
                    } else {
                        r = pcode_right(r, sa);
                        // Don't know what the new high bits are
                        r |= fullmask.wrapping_shr(sa as u32) ^ fullmask;
                    }
                    resmask = r;
                }
            }
            CpuiIntDiv => {
                let val = vin(0).nz_mask();
                let mut r = coveringmask(val);
                if vin(1).is_constant() {
                    // Dividing by a power of 2 is a right shift; dividing by more than a power
                    // of 2 still leaves at least that many high zero bits.
                    let sa = mostsigbit_set(vin(1).nz_mask());
                    if sa != -1 {
                        r >>= sa as u32;
                    }
                }
                resmask = r;
            }
            CpuiIntRem => {
                let val = vin(1).nz_mask().wrapping_sub(1); // Result is less than the modulus
                resmask = coveringmask(val);
            }
            CpuiPopcount => {
                let sz1 = popcount(vin(0).nz_mask());
                resmask = coveringmask(sz1 as u64) & fullmask;
            }
            CpuiLzcount => {
                resmask = coveringmask((vin(0).size() * 8) as u64) & fullmask;
            }
            CpuiSubpiece => {
                let mut r = vin(0).nz_mask();
                let sz1 = vin(1).offset() as i32;
                let small = (sz1 as u32) < 8;
                if vin(0).size() <= 8 {
                    if small {
                        r >>= 8 * sz1 as u32;
                    } else {
                        r = 0;
                    }
                } else if small {
                    // Extended precision
                    r >>= 8 * sz1 as u32;
                    if sz1 > 0 {
                        r |= fullmask << (8 * (8 - sz1)) as u32;
                    }
                } else {
                    r = fullmask;
                }
                resmask = r & fullmask;
            }
            CpuiPiece => {
                let sa = vin(1).size();
                let mut r = vin(0).nz_mask();
                r = if sa < 8 { r << (8 * sa) as u32 } else { 0 };
                r |= vin(1).nz_mask();
                resmask = r;
            }
            CpuiIntMult => {
                let val = vin(0).nz_mask();
                let mut r = vin(1).nz_mask();
                if size > 8 {
                    r = fullmask;
                } else {
                    let mut sz1 = mostsigbit_set(val);
                    let mut sz2 = mostsigbit_set(r);
                    if sz1 == -1 || sz2 == -1 {
                        r = 0;
                    } else {
                        let l1 = leastsigbit_set(val);
                        let l2 = leastsigbit_set(r);
                        let sa = l1 + l2;
                        if sa >= 8 * size {
                            r = 0;
                        } else {
                            sz1 = sz1 - l1 + 1;
                            sz2 = sz2 - l2 + 1;
                            let mut total = sz1 + sz2;
                            if sz1 == 1 || sz2 == 1 {
                                total -= 1;
                            }
                            r = fullmask;
                            if total < 8 * size {
                                r >>= (8 * size - total) as u32;
                            }
                            r = (r << sa as u32) & fullmask;
                        }
                    }
                }
                resmask = r;
            }
            CpuiIntAdd => {
                let mut r = vin(0).nz_mask();
                if r != fullmask {
                    let othermask = vin(1).nz_mask();
                    if othermask & r == 0 {
                        r |= othermask;
                    } else {
                        r |= othermask;
                        r |= r << 1; // Account for possible carries
                    }
                    r &= fullmask;
                }
                resmask = r;
            }
            CpuiMultiequal => {
                if self.inrefs.is_empty() {
                    resmask = fullmask;
                } else {
                    let mut r = 0u64;
                    for i in 0..self.inrefs.len() {
                        if cliploop {
                            if let Some(p) = self.parent {
                                if blocks.is_loop_in(p, i) {
                                    continue;
                                }
                            }
                        }
                        r |= vin(i).nz_mask();
                    }
                    resmask = r;
                }
            }
            CpuiCall | CpuiCallind | CpuiCpoolref => {
                // In certain cases we know the output is strictly boolean
                resmask = if self.is_calculated_bool() { 1 } else { fullmask };
            }
            _ => resmask = fullmask,
        }
        resmask
    }
}
