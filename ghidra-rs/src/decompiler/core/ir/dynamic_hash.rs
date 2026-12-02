//! Hashes that identify temporary varnodes and constants by their data-flow neighbourhood
//! (`dynamic.hh` / `dynamic.cc`).
//!
//! Most varnodes are identified by their storage address and the address of the op that defines
//! them. A temporary register (or a constant) has no stable address, so a [`DynamicHash`] describes
//! it by hashing the local data-flow: the op that reads or writes it, and (depending on the
//! *method*, 0 to 3 for varnodes and 4 to 6 for ops) one more level of inputs and/or outputs. The
//! hash packs the method, the op-code, the slot and a collision count and position into 64 bits;
//! together with the address of the op it is what a *dynamic* symbol stores, and the Java-side
//! `DynamicHash` produces the same values.
//!
//! The hash is calculated over an [`IrGraph`] (the varnode and op arenas) and the
//! [`AddrSpaceManager`], which supplies the byte count of an address.

use std::collections::HashSet;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::crc32::crc_update;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};
use super::op_graph::IrGraph;

/// How an op-code is hashed (`DynamicHash::transtable`): related operators share one value (`INT_SUB`
/// hashes as `INT_ADD`, `PTRADD` and `PTRSUB` likewise, `INT_LEFT` as `INT_MULT`, ...) and 0 means the
/// op is skipped (`CAST`, and the unused slot) so the hash is the same whether or not it is present.
pub fn trans(opc: OpCode) -> u32 {
    use OpCode::*;
    let t = match opc {
        DoNotUseMeIAmEnumElementZero | CpuiUnused1 | CpuiCast | CpuiMax => return 0,
        CpuiCopy => CpuiCopy,
        CpuiLoad => CpuiLoad,
        CpuiStore => CpuiStore,
        CpuiBranch => CpuiBranch,
        CpuiCbranch => CpuiCbranch,
        CpuiBranchind => CpuiBranchind,
        CpuiCall => CpuiCall,
        CpuiCallind => CpuiCallind,
        CpuiCallother => CpuiCallother,
        CpuiReturn => CpuiReturn,
        CpuiIntEqual | CpuiIntNotequal => CpuiIntEqual,
        CpuiIntSless | CpuiIntSlessequal => CpuiIntSless,
        CpuiIntLess | CpuiIntLessequal => CpuiIntLess,
        CpuiIntZext => CpuiIntZext,
        CpuiIntSext => CpuiIntSext,
        CpuiIntAdd | CpuiIntSub | CpuiPtradd | CpuiPtrsub => CpuiIntAdd,
        CpuiIntCarry => CpuiIntCarry,
        CpuiIntScarry => CpuiIntScarry,
        CpuiIntSborrow => CpuiIntSborrow,
        CpuiInt2comp => CpuiInt2comp,
        CpuiIntNegate => CpuiIntNegate,
        CpuiIntXor => CpuiIntXor,
        CpuiIntAnd => CpuiIntAnd,
        CpuiIntOr => CpuiIntOr,
        CpuiIntLeft | CpuiIntMult => CpuiIntMult,
        CpuiIntRight => CpuiIntRight,
        CpuiIntSright => CpuiIntSright,
        CpuiIntDiv => CpuiIntDiv,
        CpuiIntSdiv => CpuiIntSdiv,
        CpuiIntRem => CpuiIntRem,
        CpuiIntSrem => CpuiIntSrem,
        CpuiBoolNegate => CpuiBoolNegate,
        CpuiBoolXor => CpuiBoolXor,
        CpuiBoolAnd => CpuiBoolAnd,
        CpuiBoolOr => CpuiBoolOr,
        CpuiFloatEqual | CpuiFloatNotequal => CpuiFloatEqual,
        CpuiFloatLess | CpuiFloatLessequal => CpuiFloatLess,
        CpuiFloatNan => CpuiFloatNan,
        CpuiFloatAdd | CpuiFloatSub => CpuiFloatAdd,
        CpuiFloatDiv => CpuiFloatDiv,
        CpuiFloatMult => CpuiFloatMult,
        CpuiFloatNeg => CpuiFloatNeg,
        CpuiFloatAbs => CpuiFloatAbs,
        CpuiFloatSqrt => CpuiFloatSqrt,
        CpuiFloatInt2float => CpuiFloatInt2float,
        CpuiFloatFloat2float => CpuiFloatFloat2float,
        CpuiFloatTrunc => CpuiFloatTrunc,
        CpuiFloatCeil => CpuiFloatCeil,
        CpuiFloatFloor => CpuiFloatFloor,
        CpuiFloatRound => CpuiFloatRound,
        CpuiMultiequal => CpuiMultiequal,
        CpuiIndirect => CpuiIndirect,
        CpuiPiece => CpuiPiece,
        CpuiSubpiece => CpuiSubpiece,
        CpuiSegmentop => CpuiSegmentop,
        CpuiCpoolref => CpuiCpoolref,
        CpuiNew => CpuiNew,
        CpuiInsert => CpuiInsert,
        CpuiZpull => CpuiZpull,
        CpuiPopcount => CpuiPopcount,
        CpuiLzcount => CpuiLzcount,
        CpuiSpull => CpuiSpull,
    };
    t as u32
}

/// An edge of the hashed sub-graph (`ToOpEdge`): from an input varnode to the op that reads it
/// (`slot >= 0`), or from an op to the varnode it defines (`slot == -1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToOpEdge {
    op: OpId,
    slot: i32,
}

impl ToOpEdge {
    /// An edge on `op` through `slot` (-1 for the output).
    pub fn new(op: OpId, slot: i32) -> Self {
        ToOpEdge { op, slot }
    }

    /// The op defining the edge (`getOp`).
    pub fn op(&self) -> OpId {
        self.op
    }

    /// The slot of the starting varnode, -1 for the op's output (`getSlot`).
    pub fn slot(&self) -> i32 {
        self.slot
    }

    /// Is this edge ordered before `op2` (`operator<`)? By op address, then op order, then slot, so
    /// the hash does not depend on the order edges were discovered in.
    pub fn less(&self, g: &IrGraph, op2: &ToOpEdge) -> bool {
        let s1 = g.obank[self.op].seq_num();
        let s2 = g.obank[op2.op].seq_num();
        if s1.addr() != s2.addr() {
            return s1.addr() < s2.addr();
        }
        if s1.order() != s2.order() {
            return s1.order() < s2.order();
        }
        self.slot < op2.slot
    }

    /// Fold this edge into a hash accumulator (`hash`): the slot, the translated op-code and every
    /// byte of the op's address.
    pub fn hash(&self, g: &IrGraph, spaces: &AddrSpaceManager, mut reg: u32) -> u32 {
        let op = &g.obank[self.op];
        reg = crc_update(reg, self.slot as u32);
        reg = crc_update(reg, trans(op.code()));
        let addr = op.seq_num().addr();
        let mut val = addr.offset;
        let sz = addr.addr_size(spaces);
        for _ in 0..sz {
            reg = crc_update(reg, val as u32); // Hash in the address
            val >>= 8;
        }
        reg
    }
}

/// Calculates and decodes the hash of a varnode (or op) from its place in the data-flow
/// (`DynamicHash`).
///
/// [`calc_hash_varnode`](Self::calc_hash_varnode) hashes one varnode with a given method;
/// [`unique_hash_varnode`](Self::unique_hash_varnode) picks the simplest method for which the hash
/// is unique among the varnodes attached to ops at the same address. The results are
/// [`hash`](Self::hash) and [`address`](Self::address). [`find_varnode`](Self::find_varnode) goes
/// the other way.
#[derive(Clone, Debug)]
pub struct DynamicHash {
    vnproc: usize,
    opproc: usize,
    opedgeproc: usize,
    markop: Vec<OpId>,
    markvn: Vec<VarnodeId>,
    vnedge: Vec<VarnodeId>,
    opedge: Vec<ToOpEdge>,
    // the `setMark` scratch flags of the nodes in the sub-graph
    opmarks: HashSet<OpId>,
    vnmarks: HashSet<VarnodeId>,
    addrresult: Address,
    hash: u64,
}

impl Default for DynamicHash {
    fn default() -> Self {
        DynamicHash::new()
    }
}

impl DynamicHash {
    /// A calculator with no result yet.
    pub fn new() -> Self {
        DynamicHash {
            vnproc: 0,
            opproc: 0,
            opedgeproc: 0,
            markop: Vec::new(),
            markvn: Vec::new(),
            vnedge: Vec::new(),
            opedge: Vec::new(),
            opmarks: HashSet::new(),
            vnmarks: HashSet::new(),
            addrresult: Address::invalid(),
            hash: 0,
        }
    }

    /// The (current) hash value (`getHash`); 0 means no hash could be calculated.
    pub fn hash(&self) -> u64 {
        self.hash
    }

    /// The (current) address of the op closest to the hashed node (`getAddress`).
    pub fn address(&self) -> Address {
        self.addrresult
    }

    /// Reset the sub-graph; called for each additional hash after the first (`clear`).
    pub fn clear(&mut self) {
        self.markop.clear();
        self.markvn.clear();
        self.vnedge.clear();
        self.opedge.clear();
    }

    /// Add the edge between a varnode and its defining op, looking through skipped ops (`buildVnUp`).
    fn build_vn_up(&mut self, g: &IrGraph, mut vn: VarnodeId) {
        let op;
        loop {
            if !g.vbank[vn].is_written() {
                return;
            }
            let Some(def) = g.vbank[vn].def() else { return };
            if trans(g.obank[def].code()) != 0 {
                op = def; // Do not ignore this operation
                break;
            }
            match g.obank[def].input(0) {
                Some(i) => vn = i,
                None => return,
            }
        }
        self.opedge.push(ToOpEdge::new(op, -1));
    }

    /// Add the edges between a varnode and the ops that read it, looking through skipped ops
    /// (`buildVnDown`).
    fn build_vn_down(&mut self, g: &IrGraph, vn: VarnodeId) {
        let insize = self.opedge.len();
        for &first in g.vbank[vn].descend() {
            let mut op = Some(first);
            let mut tmpvn = vn;
            while let Some(o) = op {
                if trans(g.obank[o].code()) != 0 {
                    break;
                }
                match g.obank[o].output() {
                    None => op = None,
                    Some(out) => {
                        tmpvn = out;
                        op = g.vbank[out].lone_descend();
                    }
                }
            }
            let Some(o) = op else { continue };
            let Some(slot) = g.obank[o].get_slot(tmpvn) else { continue };
            self.opedge.push(ToOpEdge::new(o, slot as i32));
        }
        if self.opedge.len() - insize > 1 {
            // `sort`: not stable, but two edges never compare equal (distinct op or slot)
            let tail: Vec<ToOpEdge> = self.opedge.drain(insize..).collect();
            let mut tail = tail;
            tail.sort_by(|a, b| {
                if a.less(g, b) {
                    std::cmp::Ordering::Less
                } else if b.less(g, a) {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                }
            });
            self.opedge.extend(tail);
        }
    }

    /// Move the input varnodes of an op into staging (`buildOpUp`).
    fn build_op_up(&mut self, g: &IrGraph, op: OpId) {
        for i in 0..g.obank[op].num_input() {
            if let Some(vn) = g.obank[op].input(i) {
                self.vnedge.push(vn);
            }
        }
    }

    /// Move the output varnode of an op into staging (`buildOpDown`).
    fn build_op_down(&mut self, g: &IrGraph, op: OpId) {
        if let Some(vn) = g.obank[op].output() {
            self.vnedge.push(vn);
        }
    }

    /// Move staged varnodes into the sub-graph and mark them (`gatherUnmarkedVn`).
    fn gather_unmarked_vn(&mut self) {
        for i in 0..self.vnedge.len() {
            let vn = self.vnedge[i];
            if !self.vnmarks.insert(vn) {
                continue;
            }
            self.markvn.push(vn);
        }
        self.vnedge.clear();
    }

    /// Mark any new ops of the sub-graph (`gatherUnmarkedOp`).
    fn gather_unmarked_op(&mut self) {
        while self.opedgeproc < self.opedge.len() {
            let op = self.opedge[self.opedgeproc].op();
            self.opedgeproc += 1;
            if !self.opmarks.insert(op) {
                continue;
            }
            self.markop.push(op);
        }
    }

    /// Calculate the hash for an op and slot with method 4, 5 or 6 (`calcHash(op,slot,method)`).
    ///
    /// The slot may come from a hash made for a different op, so a slot that does not fit gives
    /// hash 0 and an invalid address.
    pub fn calc_hash_op(&mut self, g: &IrGraph, spaces: &AddrSpaceManager, op: OpId, slot: i32, method: u32) {
        let root;
        if slot < 0 {
            match g.obank[op].output() {
                Some(r) => root = r,
                None => {
                    self.hash = 0;
                    self.addrresult = Address::invalid();
                    return; // slot does not fit op
                }
            }
        } else {
            let inp = if (slot as usize) < g.obank[op].num_input() { g.obank[op].input(slot as usize) } else { None };
            match inp {
                Some(r) => root = r,
                None => {
                    self.hash = 0;
                    self.addrresult = Address::invalid();
                    return; // slot does not fit op
                }
            }
        }
        self.vnproc = 0;
        self.opproc = 0;
        self.opedgeproc = 0;

        self.opedge.push(ToOpEdge::new(op, slot));
        match method {
            4 => {}
            5 => {
                self.gather_unmarked_op();
                while self.opproc < self.markop.len() {
                    self.build_op_up(g, self.markop[self.opproc]);
                    self.opproc += 1;
                }
                self.gather_unmarked_vn();
                while self.vnproc < self.markvn.len() {
                    self.build_vn_up(g, self.markvn[self.vnproc]);
                    self.vnproc += 1;
                }
            }
            6 => {
                self.gather_unmarked_op();
                while self.opproc < self.markop.len() {
                    self.build_op_down(g, self.markop[self.opproc]);
                    self.opproc += 1;
                }
                self.gather_unmarked_vn();
                while self.vnproc < self.markvn.len() {
                    self.build_vn_down(g, self.markvn[self.vnproc]);
                    self.vnproc += 1;
                }
            }
            _ => {}
        }
        self.piece_together_hash(g, spaces, root, method);
    }

    /// Calculate the hash of a varnode with a method (`calcHash(root,method)`).
    ///
    /// A sub-graph is grown from `root`: method 0 takes just the ops reading or writing it, method 1
    /// one more level of inputs, method 2 one more level of outputs, method 3 both. Read the result
    /// with [`hash`](Self::hash) and [`address`](Self::address).
    pub fn calc_hash_varnode(&mut self, g: &IrGraph, spaces: &AddrSpaceManager, root: VarnodeId, method: u32) {
        self.vnproc = 0;
        self.opproc = 0;
        self.opedgeproc = 0;

        self.vnedge.push(root);
        self.gather_unmarked_vn();
        for i in self.vnproc..self.markvn.len() {
            self.build_vn_up(g, self.markvn[i]);
        }
        while self.vnproc < self.markvn.len() {
            self.build_vn_down(g, self.markvn[self.vnproc]);
            self.vnproc += 1;
        }

        match method {
            1 => {
                self.gather_unmarked_op();
                while self.opproc < self.markop.len() {
                    self.build_op_up(g, self.markop[self.opproc]);
                    self.opproc += 1;
                }
                self.gather_unmarked_vn();
                while self.vnproc < self.markvn.len() {
                    self.build_vn_up(g, self.markvn[self.vnproc]);
                    self.vnproc += 1;
                }
            }
            2 => {
                self.gather_unmarked_op();
                while self.opproc < self.markop.len() {
                    self.build_op_down(g, self.markop[self.opproc]);
                    self.opproc += 1;
                }
                self.gather_unmarked_vn();
                while self.vnproc < self.markvn.len() {
                    self.build_vn_down(g, self.markvn[self.vnproc]);
                    self.vnproc += 1;
                }
            }
            3 => {
                self.gather_unmarked_op();
                while self.opproc < self.markop.len() {
                    self.build_op_up(g, self.markop[self.opproc]);
                    self.opproc += 1;
                }
                self.gather_unmarked_vn();
                while self.vnproc < self.markvn.len() {
                    self.build_vn_down(g, self.markvn[self.vnproc]);
                    self.vnproc += 1;
                }
            }
            _ => {}
        }
        self.piece_together_hash(g, spaces, root, method);
    }

    /// Calculate the 32-bit hash of the collected edges and build the 64-bit hash from it, the
    /// method, the op-code and the slot of the op attached to the root (`pieceTogetherHash`).
    fn piece_together_hash(&mut self, g: &IrGraph, spaces: &AddrSpaceManager, root: VarnodeId, method: u32) {
        self.vnmarks.clear(); // Clear our marks
        self.opmarks.clear();

        if self.opedge.is_empty() {
            self.hash = 0;
            self.addrresult = Address::invalid();
            return;
        }

        let rootvn = &g.vbank[root];
        let mut reg: u32 = 0x3ba0fe06; // Calculate the 32-bit hash

        // Hash in information about the root
        reg = crc_update(reg, rootvn.size() as u32);
        if rootvn.is_constant() {
            let mut val = rootvn.offset();
            for _ in 0..rootvn.size() {
                reg = crc_update(reg, val as u32);
                val >>= 8;
            }
        }

        for e in &self.opedge {
            reg = e.hash(g, spaces, reg);
        }

        // Build the final 64-bit hash
        let mut op = self.opedge[0].op();
        let mut slot = self.opedge[0].slot();
        let mut attachedop = true;
        let mut ct = 0;
        while ct < self.opedge.len() {
            // Find op that is directly attached to root, i.e. not a skip op
            op = self.opedge[ct].op();
            slot = self.opedge[ct].slot();
            if slot < 0 && g.obank[op].output() == Some(root) {
                break;
            }
            if slot >= 0 && g.obank[op].input(slot as usize) == Some(root) {
                break;
            }
            ct += 1;
        }
        if ct == self.opedge.len() {
            // If everything attached to the root was a skip op
            op = self.opedge[0].op(); // Return op that is not attached directly
            slot = self.opedge[0].slot();
            attachedop = false;
        }

        // 15 bits unused
        let mut hash: u64 = if attachedop { 0 } else { 1 };
        hash <<= 4;
        hash |= method as u64; // 4-bits
        hash <<= 7;
        hash |= trans(g.obank[op].code()) as u64; // 7-bits
        hash <<= 5;
        hash |= (slot & 0x1f) as u64; // 5-bits

        hash <<= 32;
        hash |= reg as u64; // 32-bits for the neighborhood hash
        self.hash = hash;
        self.addrresult = g.obank[op].seq_num().addr();
    }

    /// Follow the data-flow from a skipped op (`CAST`) to an op that is hashed, adjusting the op and
    /// slot (`moveOffSkip`). `None` means the data-flow path ends (reading direction only; see the
    /// body for the C++ asymmetry).
    fn move_off_skip(g: &IrGraph, mut op: OpId, mut slot: i32) -> Option<(OpId, i32)> {
        while trans(g.obank[op].code()) == 0 {
            if slot >= 0 {
                let vn = g.obank[op].output()?;
                let next = g.vbank[vn].lone_descend()?; // end of the data-flow path
                slot = g.obank[next].get_slot(vn)? as i32;
                op = next;
            } else {
                let vn = g.obank[op].input(0)?;
                if !g.vbank[vn].is_written() {
                    // C++ returns here leaving `op` the skipped op (only the output direction
                    // yields a null op), so the caller goes on to hash that op
                    return Some((op, slot));
                }
                op = g.vbank[vn].def()?;
            }
        }
        Some((op, slot))
    }

    /// Select the simplest method (0 to 3) whose hash of `root` is unique among the varnodes
    /// attached to ops at the same address, and encode it (`uniqueHash(Varnode*,fd)`).
    ///
    /// If no method is unique, the hash records the smallest number of collisions, the method that
    /// gave it and the position of the root in the collision list (at most 8 collisions are
    /// tracked). On failure the hash is 0 and the address invalid.
    pub fn unique_hash_varnode(&mut self, g: &IrGraph, spaces: &AddrSpaceManager, root: VarnodeId) {
        let mut champion: Vec<VarnodeId> = Vec::new();
        let maxduplicates = 8;
        let mut tmphash = 0u64;
        let mut tmpaddr = Address::invalid();

        for method in 0..4u32 {
            self.clear();
            self.calc_hash_varnode(g, spaces, root, method);
            if self.hash == 0 {
                return; // Can't get a good hash
            }
            tmphash = self.hash;
            tmpaddr = self.addrresult;
            let vnlist = Self::gather_first_level_vars(g, &tmpaddr, tmphash);
            let mut vnlist2: Vec<VarnodeId> = Vec::new();
            for tmpvn in vnlist {
                self.clear();
                self.calc_hash_varnode(g, spaces, tmpvn, method);
                if Self::get_comparable(self.hash) == Self::get_comparable(tmphash) {
                    // Hash collision
                    vnlist2.push(tmpvn);
                    if vnlist2.len() > maxduplicates {
                        break;
                    }
                }
            }
            if vnlist2.len() <= maxduplicates && (champion.is_empty() || vnlist2.len() < champion.len()) {
                champion = vnlist2;
                if champion.len() == 1 {
                    break; // Current hash is unique
                }
            }
        }
        self.finish_unique(champion.iter().position(|&v| v == root), champion.len(), tmphash, tmpaddr);
    }

    /// Encode the collision position and total of the best hash, or fail (the tail of `uniqueHash`).
    fn finish_unique(&mut self, pos: Option<usize>, count: usize, tmphash: u64, tmpaddr: Address) {
        let Some(pos) = pos.filter(|_| count > 0) else {
            self.hash = 0;
            self.addrresult = Address::invalid(); // Couldn't find a unique hash
            return;
        };
        let total = (count - 1) as u64; // total is in range [0,maxduplicates-1]
        self.hash = tmphash | ((pos as u64) << 49); // Three bits for position within the list of duplicates
        self.hash |= total << 52; // Three bits for the total number of duplicate hashes
        self.addrresult = tmpaddr;
    }

    /// Select a unique hash for an op and slot among the ops at its address, methods 4 to 6
    /// (`uniqueHash(PcodeOp*,slot,fd)`).
    ///
    /// **C++ quirk, kept:** the C++ code empties the list of ops at the address (`oplist.clear()`)
    /// inside the method loop, so no op is ever a candidate and the result is always hash 0. (The Java
    /// `DynamicHash` clears only the list of colliding ops.) Skipped ops are first moved off by
    /// following the data-flow.
    pub fn unique_hash_op(&mut self, g: &IrGraph, spaces: &AddrSpaceManager, op: OpId, slot: i32) {
        let mut champion: Vec<OpId> = Vec::new();
        let maxduplicates = 8;
        let mut tmphash = 0u64;
        let mut tmpaddr = Address::invalid();

        let Some((op, slot)) = Self::move_off_skip(g, op, slot) else {
            self.hash = 0;
            self.addrresult = Address::invalid(); // Hash cannot be calculated
            return;
        };
        let mut oplist = Self::gather_ops_at_address(g, &g.obank[op].seq_num().addr());
        for method in 4..7u32 {
            self.clear();
            self.calc_hash_op(g, spaces, op, slot, method);
            if self.hash == 0 {
                return; // Can't get a good hash
            }
            tmphash = self.hash;
            tmpaddr = self.addrresult;
            oplist.clear();
            let mut oplist2: Vec<OpId> = Vec::new();
            for &tmpop in &oplist {
                if slot as usize >= g.obank[tmpop].num_input() {
                    continue;
                }
                self.clear();
                self.calc_hash_op(g, spaces, tmpop, slot, method);
                if Self::get_comparable(self.hash) == Self::get_comparable(tmphash) {
                    // Hash collision
                    oplist2.push(tmpop);
                    if oplist2.len() > maxduplicates {
                        break;
                    }
                }
            }
            if oplist2.len() <= maxduplicates && (champion.is_empty() || oplist2.len() < champion.len()) {
                champion = oplist2;
                if champion.len() == 1 {
                    break; // Current hash is unique
                }
            }
        }
        self.finish_unique(champion.iter().position(|&o| o == op), champion.len(), tmphash, tmpaddr);
    }

    /// Find the varnode with a hash among those attached to ops at an address (`findVarnode`).
    ///
    /// The method, collision total and position are taken from the hash; the varnodes at the address
    /// are re-hashed with that method and the one at the encoded position is returned, provided the
    /// number of matching varnodes equals the encoded total.
    pub fn find_varnode(
        &mut self,
        g: &IrGraph,
        spaces: &AddrSpaceManager,
        addr: &Address,
        h: u64,
    ) -> Option<VarnodeId> {
        let method = Self::get_method_from_hash(h);
        let total = Self::get_total_from_hash(h) as usize;
        let pos = Self::get_position_from_hash(h) as usize;
        let h = Self::clear_total_position(h);
        let vnlist = Self::gather_first_level_vars(g, addr, h);
        let mut vnlist2: Vec<VarnodeId> = Vec::new();
        for tmpvn in vnlist {
            self.clear();
            self.calc_hash_varnode(g, spaces, tmpvn, method);
            if Self::get_comparable(self.hash) == Self::get_comparable(h) {
                vnlist2.push(tmpvn);
            }
        }
        if total != vnlist2.len() {
            return None;
        }
        vnlist2.get(pos).copied()
    }

    /// Find the op with a hash among the ops at an address (`findOp`), by the method, slot, collision
    /// total and position the hash encodes.
    pub fn find_op(&mut self, g: &IrGraph, spaces: &AddrSpaceManager, addr: &Address, h: u64) -> Option<OpId> {
        let method = Self::get_method_from_hash(h);
        let slot = Self::get_slot_from_hash(h);
        let total = Self::get_total_from_hash(h) as usize;
        let pos = Self::get_position_from_hash(h) as usize;
        let h = Self::clear_total_position(h);
        let oplist = Self::gather_ops_at_address(g, addr);
        let mut oplist2: Vec<OpId> = Vec::new();
        for tmpop in oplist {
            if slot >= g.obank[tmpop].num_input() as i32 {
                continue;
            }
            self.clear();
            self.calc_hash_op(g, spaces, tmpop, slot, method);
            if Self::get_comparable(self.hash) == Self::get_comparable(h) {
                oplist2.push(tmpop);
            }
        }
        if total != oplist2.len() {
            return None;
        }
        oplist2.get(pos).copied()
    }

    /// Remove duplicate varnodes from a list, keeping the first of each (`dedupVarnodes`).
    fn dedup_varnodes(varlist: &mut Vec<VarnodeId>) {
        if varlist.len() < 2 {
            return;
        }
        let mut seen = HashSet::new();
        varlist.retain(|&vn| seen.insert(vn));
    }

    /// The varnodes directly attached to the ops at an address that match the op-code, slot and
    /// attachment bit of a hash (`gatherFirstLevelVars`), in op order without duplicates.
    pub fn gather_first_level_vars(g: &IrGraph, addr: &Address, h: u64) -> Vec<VarnodeId> {
        let mut varlist = Vec::new();
        let opc_val = Self::get_op_code_from_hash(h);
        let slot = Self::get_slot_from_hash(h);
        let isnotattached = Self::get_is_not_attached(h);
        for opid in g.obank.iter_addr(*addr) {
            let mut op = opid;
            if g.obank[op].is_dead() {
                continue;
            }
            if trans(g.obank[op].code()) != opc_val {
                continue;
            }
            if slot < 0 {
                if let Some(mut vn) = g.obank[op].output() {
                    if isnotattached {
                        // If original varnode was not attached to (this) op
                        if let Some(lone) = g.vbank[vn].lone_descend() {
                            op = lone;
                            if trans(g.obank[op].code()) == 0 {
                                // Check for skipped op
                                match g.obank[op].output() {
                                    Some(o) => vn = o,
                                    None => continue,
                                }
                            }
                        }
                    }
                    varlist.push(vn);
                }
            } else if (slot as usize) < g.obank[op].num_input() {
                let Some(mut vn) = g.obank[op].input(slot as usize) else { continue };
                if isnotattached {
                    if let Some(def) = g.vbank[vn].def() {
                        if trans(g.obank[def].code()) == 0 {
                            if let Some(i0) = g.obank[def].input(0) {
                                vn = i0;
                            }
                        }
                    }
                }
                varlist.push(vn);
            }
        }
        Self::dedup_varnodes(&mut varlist);
        varlist
    }

    /// All live ops at an address, in creation order (`gatherOpsAtAddress`).
    pub fn gather_ops_at_address(g: &IrGraph, addr: &Address) -> Vec<OpId> {
        g.obank.iter_addr(*addr).filter(|&op| !g.obank[op].is_dead()).collect()
    }

    /// The input slot of the root encoded in a hash, -1 for an output (`getSlotFromHash`).
    pub fn get_slot_from_hash(h: u64) -> i32 {
        let res = ((h >> 32) & 0x1f) as i32;
        if res == 31 {
            -1
        } else {
            res
        }
    }

    /// The method that produced a hash (`getMethodFromHash`).
    pub fn get_method_from_hash(h: u64) -> u32 {
        ((h >> 44) & 0xf) as u32
    }

    /// The translated op-code of the op attached to the root (`getOpCodeFromHash`).
    pub fn get_op_code_from_hash(h: u64) -> u32 {
        ((h >> 37) & 0x7f) as u32
    }

    /// The position of the root among the hash collisions (`getPositionFromHash`).
    pub fn get_position_from_hash(h: u64) -> u32 {
        ((h >> 49) & 7) as u32
    }

    /// The total number of collisions of the hash, counting the root (`getTotalFromHash`).
    pub fn get_total_from_hash(h: u64) -> u32 {
        (((h >> 52) & 7) + 1) as u32
    }

    /// Was the root not directly attached to the op (`getIsNotAttached`)?
    pub fn get_is_not_attached(h: u64) -> bool {
        ((h >> 48) & 1) != 0
    }

    /// Clear the collision total and position fields so raw hashes compare (`clearTotalPosition`).
    pub fn clear_total_position(h: u64) -> u64 {
        let val = !(0x3fu64 << 49);
        h & val
    }

    /// The part of a hash that is compared for equality: the low 32 bits (`getComparable`).
    pub fn get_comparable(h: u64) -> u32 {
        h as u32
    }
}
