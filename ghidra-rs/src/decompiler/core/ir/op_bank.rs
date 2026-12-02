//! The op arena and its indexes (`op.hh` / `op.cc`, class `PcodeOpBank`).
//!
//! # Shape
//!
//! `PcodeOpBank` owns every [`PcodeOp`] of one function in a `SlotMap<OpId, PcodeOp>` and keeps
//! the C++ container's views of them:
//!
//! | C++ | here |
//! |---|---|
//! | `PcodeOpTree optree` (`map<SeqNum, PcodeOp *>`) | `BTreeMap<SeqNum, OpId>` |
//! | `deadlist`, `alivelist` | intrusive lists over [`Chain::Insert`] |
//! | `storelist`, `loadlist`, `returnlist`, `useroplist` | intrusive lists over [`Chain::Code`] |
//! | `deadandgone` | ops stay in the arena with [`PcodeOp::is_retired`] set |
//! | a basic block's `list<PcodeOp *>` | an [`OpList`] owned by the block, over [`Chain::Basic`] |
//!
//! A C++ `list::iterator` stored in an op (`insertiter`, `codeiter`, `basiciter`) is the op's own
//! prev/next links, so an iterator is an [`OpId`] and `splice`/`erase` stay O(1). Iterating while
//! mutating, as C++ does, becomes "collect the ids, then mutate" (see the `ir` module docs).
//!
//! # Seeing the arena as `OpView`/`OpLinks`
//!
//! `OpView::parent_index` is the *block index* of the op's parent, which only the block arena (D7)
//! knows, so the bank alone cannot be an `OpView`. [`OpBlocks`] pairs the bank (shared or
//! exclusive) with a [`BlockOps`] and implements `OpView` (and `OpLinks` when exclusive).

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::ops::{Index, IndexMut};

use slotmap::{Key, KeyData, SlotMap};

use crate::decompiler::core::address::{Address, SeqNum};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};
use super::op_flags::{op_addl_flags as af, op_flags as of};
use super::op_view::{BlockView, OpLinks, OpView};
use super::pcode_op::{BlockOps, Chain, PcodeOp};
use super::varnode_bank::VarnodeBank;

/// The `iop` space offset that stands for `op` (the C++ `(uintb)(uintp)op`).
///
/// An `iop` constant varnode holds a reference to an op *as an address*. The reference is the
/// slotmap key's FFI form (`KeyData::as_ffi`: generation in the high 32 bits, slot index in the
/// low 32), which is stable for the life of the op and never zero. Decode with
/// [`op_from_iop_offset`].
pub fn iop_offset(op: OpId) -> u64 {
    op.data().as_ffi()
}

/// The op referred to by an `iop` space offset (`PcodeOp::getOpFromConst`). The result is only
/// meaningful for an offset produced by [`iop_offset`] on a live (or retired) op of the same arena.
pub fn op_from_iop_offset(offset: u64) -> OpId {
    OpId::from(KeyData::from_ffi(offset))
}

// ---------------------------------------------------------------------------------------------
// Intrusive lists
// ---------------------------------------------------------------------------------------------

/// The ends and length of one intrusive list of ops (a `list<PcodeOp *>`). Which links the list
/// threads through is the [`Chain`] that the operations on it are given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpList {
    head: Option<OpId>,
    tail: Option<OpId>,
    len: usize,
}

impl OpList {
    /// An empty list.
    pub const fn new() -> OpList {
        OpList { head: None, tail: None, len: 0 }
    }
    /// The first op (`begin`), if any.
    pub const fn first(&self) -> Option<OpId> {
        self.head
    }
    /// The last op, if any.
    pub const fn last(&self) -> Option<OpId> {
        self.tail
    }
    /// Number of ops in the list.
    pub const fn len(&self) -> usize {
        self.len
    }
    /// Is the list empty?
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

type Arena = SlotMap<OpId, PcodeOp>;

fn next_of(ops: &Arena, op: OpId, c: Chain) -> Option<OpId> {
    ops[op].link(c).next
}

fn prev_of(ops: &Arena, op: OpId, c: Chain) -> Option<OpId> {
    ops[op].link(c).prev
}

/// Link `op` into `list` immediately before `before` (at the end if `None`).
fn list_insert(ops: &mut Arena, list: &mut OpList, c: Chain, before: Option<OpId>, op: OpId) {
    let prev = match before {
        Some(b) => prev_of(ops, b, c),
        None => list.tail,
    };
    {
        let l = ops[op].link_mut(c);
        l.prev = prev;
        l.next = before;
    }
    match prev {
        Some(p) => ops[p].link_mut(c).next = Some(op),
        None => list.head = Some(op),
    }
    match before {
        Some(b) => ops[b].link_mut(c).prev = Some(op),
        None => list.tail = Some(op),
    }
    list.len += 1;
}

/// Unlink `op` from `list`.
fn list_remove(ops: &mut Arena, list: &mut OpList, c: Chain, op: OpId) {
    let (prev, next) = {
        let l = ops[op].link(c);
        (l.prev, l.next)
    };
    match prev {
        Some(p) => ops[p].link_mut(c).next = next,
        None => list.head = next,
    }
    match next {
        Some(n) => ops[n].link_mut(c).prev = prev,
        None => list.tail = prev,
    }
    let l = ops[op].link_mut(c);
    l.prev = None;
    l.next = None;
    list.len -= 1;
}

/// Iterator over an [`OpList`] (front to back, or back to front).
pub struct ChainIter<'a> {
    ops: &'a Arena,
    c: Chain,
    front: Option<OpId>,
    back: Option<OpId>,
    remaining: usize,
}

impl Iterator for ChainIter<'_> {
    type Item = OpId;
    fn next(&mut self) -> Option<OpId> {
        if self.remaining == 0 {
            return None;
        }
        let cur = self.front?;
        self.remaining -= 1;
        self.front = next_of(self.ops, cur, self.c);
        Some(cur)
    }
}

impl DoubleEndedIterator for ChainIter<'_> {
    fn next_back(&mut self) -> Option<OpId> {
        if self.remaining == 0 {
            return None;
        }
        let cur = self.back?;
        self.remaining -= 1;
        self.back = prev_of(self.ops, cur, self.c);
        Some(cur)
    }
}

// ---------------------------------------------------------------------------------------------
// The bank
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct CodeLists {
    store: OpList,
    load: OpList,
    ret: OpList,
    userop: OpList,
}

impl CodeLists {
    fn get_mut(&mut self, opc: OpCode) -> Option<&mut OpList> {
        match opc {
            OpCode::CpuiStore => Some(&mut self.store),
            OpCode::CpuiLoad => Some(&mut self.load),
            OpCode::CpuiReturn => Some(&mut self.ret),
            OpCode::CpuiCallother => Some(&mut self.userop),
            _ => None,
        }
    }
    fn get(&self, opc: OpCode) -> Option<&OpList> {
        match opc {
            OpCode::CpuiStore => Some(&self.store),
            OpCode::CpuiLoad => Some(&self.load),
            OpCode::CpuiReturn => Some(&self.ret),
            OpCode::CpuiCallother => Some(&self.userop),
            _ => None,
        }
    }
}

/// Container class for the p-code ops of a single function (`PcodeOpBank`).
///
/// Ops are kept under several orderings for quick access: by sequence number
/// ([`iter_all`](Self::iter_all), [`find_op`](Self::find_op)), in *alive* and *dead* lists that
/// separate raw p-code from ops fully linked into control flow, and in short lists of the
/// important op-codes (`STORE`, `LOAD`, `RETURN`, `CALLOTHER`).
#[derive(Clone, Debug, Default)]
pub struct PcodeOpBank {
    ops: Arena,
    optree: BTreeMap<SeqNum, OpId>,
    deadlist: OpList,
    alivelist: OpList,
    codelists: CodeLists,
    deadandgone: Vec<OpId>,
    uniqid: u32,
}

impl Index<OpId> for PcodeOpBank {
    type Output = PcodeOp;
    fn index(&self, id: OpId) -> &PcodeOp {
        &self.ops[id]
    }
}

/// Mutable access is for the attribute setters of [`PcodeOp`]. Everything that could desynchronise
/// the bank's indexes (the op-code, the sequence-number key, the list links) is private to
/// `PcodeOp` and reachable only through the bank's methods.
impl IndexMut<OpId> for PcodeOpBank {
    fn index_mut(&mut self, id: OpId) -> &mut PcodeOp {
        &mut self.ops[id]
    }
}

impl PcodeOpBank {
    /// An empty container (`PcodeOpBank()`).
    pub fn new() -> PcodeOpBank {
        PcodeOpBank::default()
    }

    /// Clear all ops and reset the unique-id counter (`clear`).
    pub fn clear(&mut self) {
        *self = PcodeOpBank::default();
    }

    /// Set the unique id counter (`setUniqId`).
    pub fn set_uniq_id(&mut self, val: u32) {
        self.uniqid = val;
    }

    /// The next unique id (`getUniqId`).
    pub fn uniq_id(&self) -> u32 {
        self.uniqid
    }

    /// Are there no (unretired) ops (`empty`)?
    pub fn is_empty(&self) -> bool {
        self.optree.is_empty()
    }

    /// Number of ops that have not been destroyed.
    pub fn len(&self) -> usize {
        self.optree.len()
    }

    /// The op behind an id, if the arena holds it.
    pub fn get(&self, id: OpId) -> Option<&PcodeOp> {
        self.ops.get(id)
    }

    /// Ops that [`destroy`](Self::destroy) retired, in retirement order (`deadandgone`).
    pub fn retired(&self) -> &[OpId] {
        &self.deadandgone
    }

    // ---- op-code lists ---------------------------------------------------------------------

    fn add_to_code_list(&mut self, op: OpId) {
        let opc = self.ops[op].code();
        if let Some(list) = self.codelists.get_mut(opc) {
            list_insert(&mut self.ops, list, Chain::Code, None, op);
        }
    }

    fn remove_from_code_list(&mut self, op: OpId) {
        let opc = self.ops[op].code();
        if let Some(list) = self.codelists.get_mut(opc) {
            list_remove(&mut self.ops, list, Chain::Code, op);
        }
    }

    // ---- creation and destruction ----------------------------------------------------------

    fn register(&mut self, mut op: PcodeOp) -> OpId {
        let seq = op.seq_num();
        op.set_flag(of::DEAD); // Start out life as dead
        let id = self.ops.insert(op);
        self.optree.insert(seq, id);
        list_insert(&mut self.ops, &mut self.deadlist, Chain::Insert, None, id);
        id
    }

    /// Create an op with `inputs` empty input slots at address `pc` and the next unique time
    /// (`create(inputs, pc)`). The op is appended to the dead list and has no op-code yet.
    pub fn create(&mut self, inputs: usize, pc: Address) -> OpId {
        let sq = SeqNum::new(pc, self.uniqid);
        self.uniqid += 1;
        self.register(PcodeOp::new(inputs, sq))
    }

    /// Create an op with a specific sequence number, suitable for cloning and restoring from XML
    /// (`create(inputs, sq)`). The unique id counter moves past `sq.time()`.
    ///
    /// # Errors
    /// An op with the same `(address, time)` exists. (C++ silently replaces the `optree` entry,
    /// which later desynchronises `destroy`.)
    pub fn create_with_seq(&mut self, inputs: usize, sq: SeqNum) -> CoreResult<OpId> {
        if self.optree.contains_key(&sq) {
            return Err(CoreError::low("Duplicate sequence number for new op"));
        }
        if sq.time() >= self.uniqid {
            self.uniqid = sq.time() + 1;
        }
        Ok(self.register(PcodeOp::new(inputs, sq)))
    }

    /// Retire a dead op: remove it from every index and put it on the `deadandgone` list
    /// (`destroy`). The op stays in the arena, still marked dead, so ids that reference it keep
    /// resolving.
    ///
    /// # Errors
    /// The op is not dead (`Deleting integrated op`) or was already retired.
    pub fn destroy(&mut self, op: OpId) -> CoreResult<()> {
        if !self.ops[op].is_dead() || self.ops[op].is_retired() {
            return Err(CoreError::low("Deleting integrated op"));
        }
        let seq = self.ops[op].seq_num();
        self.optree.remove(&seq);
        list_remove(&mut self.ops, &mut self.deadlist, Chain::Insert, op);
        self.remove_from_code_list(op);
        self.ops[op].set_retired();
        self.deadandgone.push(op);
        Ok(())
    }

    /// Retire every op in the dead list (`destroyDead`).
    pub fn destroy_dead(&mut self) {
        let dead: Vec<OpId> = self.iter_dead().collect();
        for op in dead {
            self.destroy(op).expect("an op of the dead list is dead and not retired");
        }
    }

    /// Give an op a new op-code, moving it between the op-code lists as needed
    /// (`changeOpcode`). The flags derived from the op-code are refreshed.
    pub fn change_opcode(&mut self, op: OpId, newopc: OpCode) {
        if self.ops[op].has_opcode() && !self.ops[op].is_retired() {
            self.remove_from_code_list(op);
        }
        self.ops[op].set_opcode(newopc);
        if !self.ops[op].is_retired() {
            self.add_to_code_list(op);
        }
    }

    /// Move a dead op to the end of the alive list (`markAlive`).
    ///
    /// # Errors
    /// The op is not in the dead list.
    pub fn mark_alive(&mut self, op: OpId) -> CoreResult<()> {
        if !self.ops[op].is_dead() || self.ops[op].is_retired() {
            return Err(CoreError::low("Marking an op alive which is not dead"));
        }
        list_remove(&mut self.ops, &mut self.deadlist, Chain::Insert, op);
        self.ops[op].clear_flag(of::DEAD);
        list_insert(&mut self.ops, &mut self.alivelist, Chain::Insert, None, op);
        Ok(())
    }

    /// Move an alive op to the end of the dead list (`markDead`).
    ///
    /// # Errors
    /// The op is not in the alive list.
    pub fn mark_dead(&mut self, op: OpId) -> CoreResult<()> {
        if self.ops[op].is_dead() {
            return Err(CoreError::low("Marking an op dead which is not alive"));
        }
        list_remove(&mut self.ops, &mut self.alivelist, Chain::Insert, op);
        self.ops[op].set_flag(of::DEAD);
        list_insert(&mut self.ops, &mut self.deadlist, Chain::Insert, None, op);
        Ok(())
    }

    /// Move a dead op to right after another dead op in the dead list (`insertAfterDead`).
    ///
    /// # Errors
    /// Either op is not dead (`Dead move called on ops which aren't dead`), or they are the same.
    pub fn insert_after_dead(&mut self, op: OpId, prev: OpId) -> CoreResult<()> {
        if !self.ops[op].is_dead() || !self.ops[prev].is_dead() || op == prev {
            return Err(CoreError::low("Dead move called on ops which aren't dead"));
        }
        list_remove(&mut self.ops, &mut self.deadlist, Chain::Insert, op);
        let after = next_of(&self.ops, prev, Chain::Insert);
        list_insert(&mut self.ops, &mut self.deadlist, Chain::Insert, after, op);
        Ok(())
    }

    /// Move the run `firstop..=lastop` of the dead list to right after `prev`
    /// (`moveSequenceDead`). Moving a run to where it already is does nothing.
    ///
    /// # Errors
    /// The ops are not all dead, `lastop` does not follow `firstop`, or `prev` is inside the run.
    pub fn move_sequence_dead(&mut self, firstop: OpId, lastop: OpId, prev: OpId) -> CoreResult<()> {
        let bad = || CoreError::low("Dead move called on ops which aren't dead");
        if next_of(&self.ops, prev, Chain::Insert) == Some(firstop) {
            return Ok(()); // Degenerate move
        }
        let mut run = Vec::new();
        let mut cur = Some(firstop);
        loop {
            let Some(o) = cur else { return Err(bad()) };
            if !self.ops[o].is_dead() || o == prev {
                return Err(bad());
            }
            run.push(o);
            if o == lastop {
                break;
            }
            cur = next_of(&self.ops, o, Chain::Insert);
        }
        if !self.ops[prev].is_dead() {
            return Err(bad());
        }
        for &o in &run {
            list_remove(&mut self.ops, &mut self.deadlist, Chain::Insert, o);
        }
        // The run is inserted in order ahead of the op that followed `prev`.
        let before = next_of(&self.ops, prev, Chain::Insert);
        for &o in &run {
            list_insert(&mut self.ops, &mut self.deadlist, Chain::Insert, before, o);
        }
        Ok(())
    }

    /// Mark every `COPY` in the run `firstop..=lastop` of the alive/dead list as incidental
    /// (`markIncidentalCopy`).
    pub fn mark_incidental_copy(&mut self, firstop: OpId, lastop: OpId) {
        let mut cur = Some(firstop);
        while let Some(o) = cur {
            if self.ops[o].code() == OpCode::CpuiCopy {
                self.ops[o].set_additional_flag(af::INCIDENTAL_COPY);
            }
            if o == lastop {
                break;
            }
            cur = next_of(&self.ops, o, Chain::Insert);
        }
    }

    // ---- generic list access (for the owners of Chain::Basic lists) ---------------------------

    /// Link `op` into `list` before `before` (the end if `None`) on the given chain. Block ports
    /// use this with [`Chain::Basic`]; the bank's own lists are managed by its methods.
    pub fn chain_insert(&mut self, list: &mut OpList, c: Chain, before: Option<OpId>, op: OpId) {
        list_insert(&mut self.ops, list, c, before, op);
    }

    /// Unlink `op` from `list` on the given chain.
    pub fn chain_remove(&mut self, list: &mut OpList, c: Chain, op: OpId) {
        list_remove(&mut self.ops, list, c, op);
    }

    /// Iterate a list on the given chain.
    pub fn chain_iter(&self, list: &OpList, c: Chain) -> ChainIter<'_> {
        ChainIter { ops: &self.ops, c, front: list.head, back: list.tail, remaining: list.len }
    }

    /// The op after `op` on a chain (`++iter`), or `None` at the end.
    pub fn chain_next(&self, op: OpId, c: Chain) -> Option<OpId> {
        next_of(&self.ops, op, c)
    }

    /// The op before `op` on a chain (`--iter`), or `None` at the start.
    pub fn chain_prev(&self, op: OpId, c: Chain) -> Option<OpId> {
        prev_of(&self.ops, op, c)
    }

    // ---- iteration -------------------------------------------------------------------------

    /// All ops in sequence-number order (`beginAll`..`endAll`).
    pub fn iter_all(&self) -> impl DoubleEndedIterator<Item = OpId> + '_ {
        self.optree.values().copied()
    }

    /// The first op in sequence-number order (`beginAll`), or `None` for an empty bank.
    pub fn first_all(&self) -> Option<OpId> {
        self.optree.values().next().copied()
    }

    /// The op that follows `op` in sequence-number order (`++iter` on the `optree` iterator).
    ///
    /// Unlike a live iterator this survives `op` having been destroyed in the meantime: a retired
    /// op keeps its sequence number in the arena, so the walk resumes at the first remaining op
    /// after it. An action that visits ops while rules insert and delete them uses this as its
    /// cursor step.
    pub fn next_all(&self, op: OpId) -> Option<OpId> {
        use std::ops::Bound::{Excluded, Unbounded};
        let seq = self.ops[op].seq_num();
        self.optree.range((Excluded(seq), Unbounded)).next().map(|(_, id)| *id)
    }

    /// All ops at one address (`begin(addr)`..`end(addr)`), by creation time.
    pub fn iter_addr(&self, addr: Address) -> impl DoubleEndedIterator<Item = OpId> + '_ {
        self.optree
            .range(SeqNum::new(addr, 0)..=SeqNum::new(addr, u32::MAX))
            .map(|(_, &op)| op)
    }

    /// All ops from the first at or after `addr` (`begin(addr)`..`endAll`).
    pub fn iter_from_addr(&self, addr: Address) -> impl DoubleEndedIterator<Item = OpId> + '_ {
        self.optree.range(SeqNum::new(addr, 0)..).map(|(_, &op)| op)
    }

    /// All alive ops (`beginAlive`..`endAlive`), in the order they became alive.
    pub fn iter_alive(&self) -> ChainIter<'_> {
        self.chain_iter(&self.alivelist, Chain::Insert)
    }

    /// All dead ops (`beginDead`..`endDead`).
    pub fn iter_dead(&self) -> ChainIter<'_> {
        self.chain_iter(&self.deadlist, Chain::Insert)
    }

    /// The first op of the dead list.
    pub fn first_dead(&self) -> Option<OpId> {
        self.deadlist.first()
    }

    /// The first op of the alive list.
    pub fn first_alive(&self) -> Option<OpId> {
        self.alivelist.first()
    }

    /// Number of dead ops.
    pub fn num_dead(&self) -> usize {
        self.deadlist.len()
    }

    /// Number of alive ops.
    pub fn num_alive(&self) -> usize {
        self.alivelist.len()
    }

    /// All ops sharing an op-code (`begin(opc)`..`end(opc)`). Only `STORE`, `LOAD`, `RETURN` and
    /// `CALLOTHER` have a dedicated list; any other op-code yields nothing, as in C++.
    pub fn iter_opcode(&self, opc: OpCode) -> ChainIter<'_> {
        static EMPTY: OpList = OpList::new();
        let list = self.codelists.get(opc).unwrap_or(&EMPTY);
        self.chain_iter(list, Chain::Code)
    }

    // ---- searching -------------------------------------------------------------------------

    /// Find an op by sequence number (`findOp`).
    pub fn find_op(&self, num: SeqNum) -> Option<OpId> {
        self.optree.get(&num).copied()
    }

    /// The op with the biggest time at an address (`findLastOp`).
    pub fn find_last_op(&self, addr: Address) -> Option<OpId> {
        self.iter_addr(addr).next_back()
    }

    /// The first executing op for a target address, for ops not yet broken into basic blocks
    /// (`target(addr)`): the first op at or after `addr`, moved back to the start of its
    /// instruction to account for delay slots.
    pub fn target_at(&self, addr: Address) -> Option<OpId> {
        let first = self.iter_from_addr(addr).next()?;
        Some(self.target(first))
    }

    // ---- data-flow-order queries on ops --------------------------------------------------------

    /// The starting op of the instruction `op` belongs to (`PcodeOp::target`): scan backward
    /// (within the basic block, or the dead list if the op is dead) to the first op flagged as an
    /// instruction start. The start may belong to a different instruction when `op` is in a delay
    /// slot. If no op on the way is flagged, the first op of the list is returned.
    pub fn target(&self, op: OpId) -> OpId {
        let c = if self.ops[op].is_dead() { Chain::Insert } else { Chain::Basic };
        let mut cur = op;
        while !self.ops[cur].is_instruction_start() {
            match prev_of(&self.ops, cur, c) {
                Some(p) => cur = p,
                None => break,
            }
        }
        cur
    }

    /// The previous op within the op's basic block (`previousOp`).
    pub fn previous_op(&self, op: OpId) -> Option<OpId> {
        prev_of(&self.ops, op, Chain::Basic)
    }

    /// The next op in control flow (`nextOp`): the next op of the block, or the first op of the
    /// following block(s) so long as there is a single way forward (one or two out-edges, taking
    /// the first). `None` if flow ends or the op is not in a block.
    pub fn next_op(&self, op: OpId, blocks: &impl BlockOps) -> Option<OpId> {
        let mut p = self.ops[op].parent()?;
        let mut cur = next_of(&self.ops, op, Chain::Basic);
        while cur.is_none() {
            let n = blocks.size_out(p);
            if n != 1 && n != 2 {
                return None;
            }
            p = blocks.out_block(p, 0);
            cur = blocks.first_op(p);
        }
        cur
    }

    /// The op considered the fall-through of `op` in p-code terms, not assembly (`fallthru`).
    pub fn fallthru(&self, op: OpId, blocks: &impl BlockOps) -> Option<OpId> {
        if !self.ops[op].is_dead() {
            return self.next_op(op, blocks);
        }
        // Here we know an instruction is contiguous in the dead list.
        if let Some(next) = next_of(&self.ops, op, Chain::Insert) {
            if !self.ops[next].is_instruction_start() {
                return Some(next); // Same instruction: it is the fall-through
            }
        }
        let mut max = self.ops[op].seq_num();
        let mut it = op;
        while !self.ops[it].is_instruction_start() {
            match prev_of(&self.ops, it, Chain::Insert) {
                Some(p) => it = p,
                None => break,
            }
        }
        // The biggest sequence number in this instruction is probably `op` itself (it is the last
        // op of the instruction), but need not be because of delay-slot reordering.
        let mut cur = Some(it);
        while let Some(c) = cur {
            if c == op {
                break;
            }
            if max < self.ops[c].seq_num() {
                max = self.ops[c].seq_num();
            }
            cur = next_of(&self.ops, c, Chain::Insert);
        }
        use std::ops::Bound::{Excluded, Unbounded};
        self.optree.range((Excluded(max), Unbounded)).next().map(|(_, &o)| o)
    }

    /// Compare the execution order of two ops (`compareOrder`): `-1` if `op` executes earlier
    /// (dominates), `1` if `bop` does, `0` if there is no absolute order.
    pub fn compare_order(&self, op: OpId, bop: OpId, blocks: &impl BlockOps) -> i32 {
        let (a, b) = (&self.ops[op], &self.ops[bop]);
        if a.parent() == b.parent() {
            return if a.order() < b.order() { -1 } else { 1 };
        }
        let (Some(pa), Some(pb)) = (a.parent(), b.parent()) else {
            return 0;
        };
        match blocks.find_common_block(pa, pb) {
            Some(c) if c == pa => -1,
            Some(c) if c == pb => 1,
            _ => 0,
        }
    }

    /// Can `op` be moved to occur right after `point` without disturbing data-flow? Only moves
    /// within one basic block are considered (`isMoveable`).
    pub fn is_moveable(
        &self,
        op: OpId,
        point: OpId,
        vbank: &VarnodeBank,
        mgr: &AddrSpaceManager,
    ) -> bool {
        if op == point {
            return true; // No movement necessary
        }
        let this = &self.ops[op];
        let mut moving_load = false;
        if this.eval_type() == of::SPECIAL {
            if this.code() == OpCode::CpuiLoad {
                moving_load = true; // Allow LOAD to be moved with additional restrictions
            } else {
                return false; // Don't move special ops
            }
        }
        if this.parent() != self.ops[point].parent() {
            return false; // Not in the same block
        }
        let out_tied = this.output().is_some_and(|o| vbank[o].is_addr_tied());
        if let Some(out) = this.output() {
            // The output cannot be moved past an op that reads it
            for &read in vbank[out].descend() {
                let r = &self.ops[read];
                if r.parent() != this.parent() {
                    continue;
                }
                if r.order() <= self.ops[point].order() {
                    return false; // Read in the block before (or at) `point`
                }
            }
        }
        // Only allow this op to be moved across a CALL in very restrictive circumstances
        let mut cross_calls = false;
        if this.eval_type() != of::SPECIAL {
            // A normal op where all inputs and the output are not address tied
            if let Some(out) = this.output() {
                if !vbank[out].is_addr_tied() && !vbank[out].is_persist() {
                    cross_calls = this
                        .inputs()
                        .iter()
                        .flatten()
                        .all(|&v| !vbank[v].is_addr_tied() && !vbank[v].is_persist());
                }
            }
        }
        let tied: Vec<VarnodeId> = this
            .inputs()
            .iter()
            .flatten()
            .copied()
            .filter(|&v| vbank[v].is_addr_tied())
            .collect();
        let mut cur = op;
        loop {
            let Some(n) = next_of(&self.ops, cur, Chain::Basic) else {
                return false; // `point` does not follow `op` in the block
            };
            cur = n;
            let o = &self.ops[cur];
            if o.eval_type() == of::SPECIAL {
                match o.code() {
                    OpCode::CpuiLoad => {
                        if out_tied {
                            return false;
                        }
                    }
                    OpCode::CpuiStore => {
                        if moving_load {
                            return false;
                        }
                        if !tied.is_empty() || out_tied {
                            return false;
                        }
                    }
                    // Let thru, deal with what's INDIRECTed around separately
                    OpCode::CpuiIndirect | OpCode::CpuiSegmentop | OpCode::CpuiCpoolref => {}
                    OpCode::CpuiCall | OpCode::CpuiCallind | OpCode::CpuiNew => {
                        if !cross_calls {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
            if let Some(oo) = o.output() {
                let ovn = &vbank[oo];
                if moving_load && ovn.is_addr_tied() {
                    return false;
                }
                for &t in &tied {
                    let tvn = &vbank[t];
                    if tvn.overlap(ovn, mgr).is_some() || ovn.overlap(tvn, mgr).is_some() {
                        return false;
                    }
                }
            }
            if cur == point {
                return true;
            }
        }
    }

    /// Number of ops reading the output of `op` (0 if it has no output).
    pub fn num_descend(&self, op: OpId, vbank: &VarnodeBank) -> usize {
        self.ops[op].output().map_or(0, |o| vbank[o].descend().len())
    }

    // ---- indirect (iop) targets --------------------------------------------------------------------

    /// The op that an `INDIRECT`'s `iop` input refers to, as recorded when input 1 was last set
    /// through [`IrGraph`](super::op_graph::IrGraph).
    pub fn indirect_target_of(&self, op: OpId) -> Option<OpId> {
        self.ops[op].iop_target()
    }

    /// Record the target op of the `iop` constant in input 1 (see
    /// [`OpView::indirect_target`]).
    pub fn set_indirect_target(&mut self, op: OpId, target: Option<OpId>) {
        self.ops[op].set_iop_target(target);
    }

    // ---- views ----------------------------------------------------------------------------------

    /// A read-only [`OpView`] of this arena that resolves block indexes through `blocks`.
    pub fn view<'a, B: BlockOps>(&'a self, blocks: B) -> OpBlocks<&'a PcodeOpBank, B> {
        OpBlocks { ops: self, blocks }
    }

    /// An [`OpLinks`] of this arena that resolves block indexes through `blocks`.
    pub fn view_mut<'a, B: BlockOps>(&'a mut self, blocks: B) -> OpBlocks<&'a mut PcodeOpBank, B> {
        OpBlocks { ops: self, blocks }
    }
}

// ---------------------------------------------------------------------------------------------
// OpView / OpLinks adapter
// ---------------------------------------------------------------------------------------------

impl<B: BlockOps + ?Sized> BlockOps for &B {
    fn block_index(&self, blk: super::ids::BlockId) -> i32 {
        (**self).block_index(blk)
    }
    fn size_out(&self, blk: super::ids::BlockId) -> usize {
        (**self).size_out(blk)
    }
    fn out_block(&self, blk: super::ids::BlockId, i: usize) -> super::ids::BlockId {
        (**self).out_block(blk, i)
    }
    fn first_op(&self, blk: super::ids::BlockId) -> Option<OpId> {
        (**self).first_op(blk)
    }
    fn is_loop_in(&self, blk: super::ids::BlockId, slot: usize) -> bool {
        (**self).is_loop_in(blk, slot)
    }
    fn find_common_block(
        &self,
        a: super::ids::BlockId,
        b: super::ids::BlockId,
    ) -> Option<super::ids::BlockId> {
        (**self).find_common_block(a, b)
    }
}

impl<B: BlockView + ?Sized> BlockView for &B {
    fn num_in(&self, blk: i32) -> usize {
        (**self).num_in(blk)
    }
    fn in_index(&self, blk: i32, j: usize) -> i32 {
        (**self).in_index(blk, j)
    }
}

/// The op arena (`&PcodeOpBank` or `&mut PcodeOpBank`) together with the block graph that gives
/// block indexes: the implementer of [`OpView`] (and, when the arena is held exclusively,
/// [`OpLinks`]) that `VarnodeBank` and `Cover` are generic over.
///
/// An op that is not in a block reads as block index `-1`.
pub struct OpBlocks<P, B> {
    /// The op arena.
    pub ops: P,
    /// The block graph.
    pub blocks: B,
}

impl<P: Borrow<PcodeOpBank>, B: BlockOps> OpView for OpBlocks<P, B> {
    fn code(&self, op: OpId) -> OpCode {
        self.ops.borrow()[op].code()
    }
    fn seq_num(&self, op: OpId) -> SeqNum {
        self.ops.borrow()[op].seq_num()
    }
    fn output(&self, op: OpId) -> Option<VarnodeId> {
        self.ops.borrow()[op].output()
    }
    fn num_input(&self, op: OpId) -> usize {
        self.ops.borrow()[op].num_input()
    }
    fn input(&self, op: OpId, slot: usize) -> Option<VarnodeId> {
        self.ops.borrow()[op].inputs().get(slot).copied().flatten()
    }
    fn parent_index(&self, op: OpId) -> i32 {
        match self.ops.borrow()[op].parent() {
            Some(b) => self.blocks.block_index(b),
            None => -1,
        }
    }
    fn is_marker(&self, op: OpId) -> bool {
        self.ops.borrow()[op].is_marker()
    }
    fn indirect_target(&self, op: OpId) -> OpId {
        self.ops.borrow()[op]
            .iop_target()
            .expect("INDIRECT op has no iop target recorded in input 1")
    }
    fn is_calculated_bool(&self, op: OpId) -> bool {
        self.ops.borrow()[op].is_calculated_bool()
    }
}

impl<B: BlockOps> OpLinks for OpBlocks<&mut PcodeOpBank, B> {
    fn set_input_raw(&mut self, op: OpId, slot: usize, vn: VarnodeId) {
        self.ops.ops[op].set_input(vn, slot);
    }
}

impl<P: Borrow<PcodeOpBank>, B: BlockOps + BlockView> BlockView for OpBlocks<P, B> {
    fn num_in(&self, blk: i32) -> usize {
        self.blocks.num_in(blk)
    }
    fn in_index(&self, blk: i32, j: usize) -> i32 {
        self.blocks.in_index(blk, j)
    }
}
