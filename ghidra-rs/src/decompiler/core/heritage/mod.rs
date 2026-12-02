//! Construction of Static Single Assignment (SSA) form (`heritage.hh`, `heritage.cc`).
//!
//! With a specific function ([`Funcdata`]), [`Heritage`] links the varnodes and p-code ops into the
//! formal data-flow graph. The full structure can be built over multiple passes: register
//! data-flow can be analysed first, and stack locations discovered and promoted to first-class
//! varnodes in a second pass.
//!
//! Varnodes for which it is not known whether they are written by an op are *free*.
//! [`Heritage::heritage`] performs a *single pass* of constructing SSA form: it collects the
//! eligible free varnodes of the pass, generally decided by address space (see [`HeritageInfo`]),
//! and links them into the data-flow. Linking gives varnodes new descendants, which has an impact
//! on dead-code elimination.
//!
//! The two big aspects of SSA construction are phi-node placement
//! ([`place_multiequals`](Heritage::place_multiequals)) and renaming ([`rename`](Heritage::rename)).
//! The `guard*` methods label and analyse data-flow across function calls, `STORE`s and `LOAD`s.
//!
//! The phi-node placement algorithm is from "The Static Single Assignment Form and its
//! Computation" by Gianfranco Bilardi and Keshav Pingali, July 22, 1999. The renaming algorithm is
//! from "Efficiently computing static single assignment form and the control dependence graph",
//! R. Cytron, J. Ferrante, B. K. Rosen, M. N. Wegman, and F. K. Zadeck, ACM TOPLAS 13(4), 1991.
//!
//! `Funcdata` owns the `Heritage` state. A pass is started with
//! [`Funcdata::op_heritage`](crate::decompiler::core::funcdata::Funcdata::op_heritage) and the
//! other `heritage` forwarders of `funcdata.hh` are in `funcdata/heritage.rs`. See the D16
//! section of `docs/decompiler-shapes.md`.

mod guard;
mod guards;
mod joins;
mod location_map;
mod normalize;
mod prefer_split;
mod stack_guards;

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::core::space::{AddrSpace, SpaceId, SpaceType};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

pub use guard::{GuardSnapshot, LoadGuard};
pub use prefer_split::{PreferSplitManager, PreferSplitRecord};
pub use location_map::{
    mem_range_flags, Added, Intersect, LocationMap, MemRange, PriorityQueue, SizePass, TaskList,
};

/// Extra boolean properties of basic blocks for the Augmented Dominator Tree (`heritage_flags`).
mod heritage_flags {
    /// Augmented Dominator Tree boundary node.
    pub const BOUNDARY_NODE: u32 = 1;
    /// Node has already been in the queue.
    pub const MARK_NODE: u32 = 2;
    /// Node has already been merged.
    pub const MERGED_NODE: u32 = 4;
}

use heritage_flags as hf;

/// Information about the heritage passes performed for a specific address space (`HeritageInfo`):
/// how long to delay heritage, how long to delay dead-code removal, whether dead code has been
/// removed in the space and whether a warning was issued.
#[derive(Clone, Debug, Default)]
pub struct HeritageInfo {
    /// The space this record describes, `None` if heritage is not performed on it.
    space: Option<SpaceId>,
    /// Is the space a `SpaceBase` space (decided when the record was made)?
    spacebase: bool,
    /// How many passes to delay heritage of this space.
    delay: i32,
    /// How many passes to delay dead-code removal of this space.
    deadcodedelay: i32,
    /// `> 0` if varnodes in this space have been eliminated.
    deadremoved: i32,
    /// `true` if the search for `LOAD` ops to guard has been performed.
    load_guard_search: bool,
    /// `true` if a warning was issued previously.
    warningissued: bool,
    /// `true` for the stack space, if the stack placeholders have not been removed.
    has_call_placeholders: bool,
}

impl HeritageInfo {
    /// The record of space `spc` (`None` for a missing space slot).
    pub fn new(spc: Option<&AddrSpace>) -> HeritageInfo {
        let mut info = HeritageInfo::default();
        if let Some(spc) = spc {
            info.delay = spc.delay();
            info.deadcodedelay = spc.deadcode_delay();
            info.spacebase = spc.space_type() == SpaceType::SpaceBase;
            if spc.is_heritaged() {
                info.space = Some(spc.index());
                info.has_call_placeholders = info.spacebase;
            }
        }
        info
    }

    /// Is heritage performed on this space?
    pub fn is_heritaged(&self) -> bool {
        self.space.is_some()
    }

    /// The number of passes heritage of this space is delayed.
    pub fn delay(&self) -> i32 {
        self.delay
    }

    /// The number of passes dead-code removal of this space is delayed.
    pub fn dead_code_delay(&self) -> i32 {
        self.deadcodedelay
    }

    /// Reset the state (`reset`). Any override of the dead-code delay is left intact.
    fn reset(&mut self) {
        self.deadremoved = 0;
        if self.space.is_some() {
            self.has_call_placeholders = self.spacebase;
        }
        self.warningissued = false;
        self.load_guard_search = false;
    }
}

/// Manages the construction of Static Single Assignment (SSA) form for one function (`Heritage`).
#[derive(Clone, Debug)]
pub struct Heritage {
    /// Disjoint cover of every heritaged memory location.
    globaldisjoint: LocationMap,
    /// Disjoint cover of the memory locations currently being heritaged.
    disjoint: TaskList,
    /// Parent to child edges of the dominator tree.
    domchild: Vec<Vec<BlockId>>,
    /// Augmented edges.
    augment: Vec<Vec<BlockId>>,
    /// Block properties for the phi-node placement algorithm ([`heritage_flags`]).
    flags: Vec<u32>,
    /// Dominator depth of the blocks.
    depth: Vec<i32>,
    /// Maximum depth of the dominator tree; -1 forces the tree to be rebuilt.
    maxdepth: i32,
    /// The current pass.
    pass: i32,
    /// Priority queue for the phi-node placement.
    pq: PriorityQueue,
    /// Blocks that need a phi-node for the range being placed.
    merge: Vec<BlockId>,
    /// Heritage status of the address spaces, by space index.
    infolist: Vec<HeritageInfo>,
    /// The `LOAD` ops that need to be guarded.
    load_guard: Vec<LoadGuard>,
    /// The `STORE` ops that take an indexed pointer into the stack.
    store_guard: Vec<LoadGuard>,
    /// The `COPY` ops generated by load guards.
    load_copy_ops: Vec<OpId>,
}

impl Default for Heritage {
    fn default() -> Self {
        Heritage::new()
    }
}

/// The index of a block in its graph, as an array index.
fn bidx(fd: &Funcdata, bl: BlockId) -> usize {
    fd.graph.blocks[bl].index() as usize
}

impl Heritage {
    /// The heritage state of a function that has no pass behind it (`Heritage` constructor).
    pub fn new() -> Heritage {
        Heritage {
            globaldisjoint: LocationMap::default(),
            disjoint: TaskList::default(),
            domchild: Vec::new(),
            augment: Vec::new(),
            flags: Vec::new(),
            depth: Vec::new(),
            maxdepth: -1,
            pass: 0,
            pq: PriorityQueue::default(),
            merge: Vec::new(),
            infolist: Vec::new(),
            load_guard: Vec::new(),
            store_guard: Vec::new(),
            load_copy_ops: Vec::new(),
        }
    }

    // ---- queries ---------------------------------------------------------------------------------

    /// The overall count of heritage passes (`getPass`).
    pub fn pass(&self) -> i32 {
        self.pass
    }

    /// The pass number when `addr` was heritaged, or -1 if it has not been (`heritagePass`).
    pub fn heritage_pass(&self, addr: &Address) -> i32 {
        self.globaldisjoint.find_pass(addr)
    }

    /// The record of the address space `spc`, if the info list has been built.
    fn info(&self, spc: SpaceId) -> Option<&HeritageInfo> {
        self.infolist.get(spc.index())
    }

    /// The record of the address space `spc`, mutable.
    fn info_mut(&mut self, spc: SpaceId) -> Option<&mut HeritageInfo> {
        self.infolist.get_mut(spc.index())
    }

    /// The number of times heritage was performed for the space (`numHeritagePasses`). A negative
    /// number is the number of passes to wait before the first heritage.
    ///
    /// # Errors
    /// The space is not heritaged, or the info list has not been built.
    pub fn num_heritage_passes(&self, spc: SpaceId) -> CoreResult<i32> {
        match self.info(spc) {
            Some(info) if info.is_heritaged() => Ok(self.pass - info.delay),
            _ => Err(CoreError::low("Trying to calculate passes for non-heritaged space")),
        }
    }

    /// Record that varnodes have been removed from the space, so that any new heritage *after* the
    /// dead-code removal can be recognised (`seenDeadCode`).
    pub fn seen_dead_code(&mut self, spc: SpaceId) {
        if let Some(info) = self.info_mut(spc) {
            info.deadremoved = 1;
        }
    }

    /// The number of passes dead-code removal is delayed for the space (`getDeadCodeDelay`).
    pub fn dead_code_delay(&self, spc: SpaceId) -> i32 {
        self.info(spc).map_or(0, |info| info.deadcodedelay)
    }

    /// Set the number of heritage passes that are skipped before dead code in the space may be
    /// removed (`setDeadCodeDelay`).
    ///
    /// # Errors
    /// The delay is less than the delay of heritage itself.
    pub fn set_dead_code_delay(&mut self, spc: SpaceId, delay: i32) -> CoreResult<()> {
        let Some(info) = self.info_mut(spc) else {
            return Err(CoreError::low("Heritage information has not been built"));
        };
        if delay < info.delay {
            return Err(CoreError::low("Illegal deadcode delay setting"));
        }
        info.deadcodedelay = delay;
        Ok(())
    }

    /// Have enough passes transpired to allow removal of dead varnodes of the space
    /// (`deadRemovalAllowed`)? If so, presumably no new varnodes will be generated for it.
    pub fn dead_removal_allowed(&self, spc: SpaceId) -> bool {
        self.info(spc).is_some_and(|info| self.pass > info.deadcodedelay)
    }

    /// [`dead_removal_allowed`](Self::dead_removal_allowed) that also records, if so, that dead
    /// code was removed from the space (`deadRemovalAllowedSeen`).
    pub fn dead_removal_allowed_seen(&mut self, spc: SpaceId) -> bool {
        let pass = self.pass;
        match self.info_mut(spc) {
            Some(info) => {
                let res = pass > info.deadcodedelay;
                if res {
                    info.deadremoved = 1;
                }
                res
            }
            None => false,
        }
    }

    /// The `LOAD` ops that are guarded (`getLoadGuards`).
    pub fn load_guards(&self) -> &[LoadGuard] {
        &self.load_guard
    }

    /// The `STORE` ops that are guarded (`getStoreGuards`).
    pub fn store_guards(&self) -> &[LoadGuard] {
        &self.store_guard
    }

    /// The guard record of a `STORE` op (`getStoreGuard`).
    pub fn store_guard(&self, op: OpId) -> Option<&LoadGuard> {
        self.store_guard.iter().find(|g| g.op == op)
    }

    // ---- state -----------------------------------------------------------------------------------

    /// Initialize the information for each address space, once, before the passes
    /// (`buildInfoList`).
    pub fn build_info_list(&mut self, spaces: &AddrSpaceManager) {
        if !self.infolist.is_empty() {
            return;
        }
        for i in 0..spaces.num_spaces() {
            self.infolist.push(HeritageInfo::new(spaces.get_space(SpaceId(i as u8))));
        }
    }

    /// Force the dominator tree to be rebuilt by the next pass (`forceRestructure`).
    pub fn force_restructure(&mut self) {
        self.maxdepth = -1;
    }

    /// Reset all analysis as if no heritage pass had taken place (`clear`). The varnodes and ops
    /// of the function are not affected.
    pub fn clear(&mut self) {
        self.disjoint.clear();
        self.globaldisjoint.clear();
        self.domchild.clear();
        self.augment.clear();
        self.flags.clear();
        self.depth.clear();
        self.merge.clear();
        for info in &mut self.infolist {
            info.reset(); // clearInfoList
        }
        self.load_guard.clear();
        self.store_guard.clear();
        self.maxdepth = -1;
        self.pass = 0;
    }

    /// Increase the dead-code delay of the space and request a restart (`bumpDeadcodeDelay`).
    ///
    /// The space must allow an additional delay and can only be incremented once. If the
    /// increment succeeds the function is marked as having a restart pending.
    fn bump_deadcode_delay(&self, fd: &mut Funcdata, spaces: &AddrSpaceManager, spc: SpaceId) {
        let s = spaces.space(spc);
        if s.space_type() != SpaceType::Processor && s.space_type() != SpaceType::SpaceBase {
            return; // Not the right kind of space
        }
        if s.delay() != s.deadcode_delay() {
            return; // there is already a global delay
        }
        if fd.override_().has_deadcode_delay(spc, spaces) {
            return; // A delay has already been installed
        }
        fd.override_mut().insert_deadcode_delay(spc, s.deadcode_delay() + 1);
        fd.set_restart_pending(true);
    }

    // ---- the dominator tree --------------------------------------------------------------------------

    /// Build the augmented dominator tree (`buildADT`). The dominator tree must already be built
    /// and the blocks be in depth-first order.
    fn build_adt(&mut self, fd: &Funcdata) -> CoreResult<()> {
        let g = fd.graph.bblocks();
        let blocks = &fd.graph.blocks;
        let list: Vec<BlockId> = blocks.components(g).to_vec();
        let size = list.len();
        if size == 0 {
            return Err(CoreError::low("Function has no basic blocks"));
        }
        let mut a = vec![0i32; size];
        let mut b = vec![0i32; size];
        let mut t = vec![0i32; size];
        let mut z = vec![0i32; size];
        let mut upstart: Vec<BlockId> = Vec::new(); // Up edges (node pair)
        let mut upend: Vec<BlockId> = Vec::new();

        self.augment.clear();
        self.augment.resize(size, Vec::new());
        self.flags.clear();
        self.flags.resize(size, 0);

        self.domchild = blocks.build_dom_tree(g);
        let (depth, maxdepth) = blocks.build_dom_depth(g);
        self.depth = depth;
        self.maxdepth = maxdepth;
        for i in 0..size {
            let x = list[i];
            for j in 0..self.domchild[i].len() {
                let v = self.domchild[i][j];
                for k in 0..blocks[v].size_in() {
                    let u = blocks[v].in_block(k);
                    if Some(u) != blocks[v].immed_dom() {
                        // If u->v is an up-edge
                        upstart.push(u); // Store edge (in dfs order)
                        upend.push(v);
                        b[blocks[u].index() as usize] += 1;
                        t[blocks[x].index() as usize] += 1;
                    }
                }
            }
        }
        for i in (0..size).rev() {
            let mut k = 0;
            let mut l = 0;
            for &child in &self.domchild[i] {
                k += a[blocks[child].index() as usize];
                l += z[blocks[child].index() as usize];
            }
            a[i] = b[i] - t[i] + k;
            z[i] = 1 + l;
            if self.domchild[i].is_empty() || z[i] > a[i] + 1 {
                self.flags[i] |= hf::BOUNDARY_NODE; // Mark this node as a boundary node
                z[i] = 1;
            }
        }
        z[0] = -1;
        for i in 1..size {
            let idom = blocks[list[i]]
                .immed_dom()
                .ok_or_else(|| CoreError::low("Block has no immediate dominator"))?;
            let j = blocks[idom].index() as usize;
            if self.flags[j] & hf::BOUNDARY_NODE != 0 {
                // If j is a boundary node
                z[i] = j as i32;
            } else {
                z[i] = z[j];
            }
        }
        for i in 0..upstart.len() {
            let v = upend[i];
            let idom = blocks[v].immed_dom().ok_or_else(|| CoreError::low("Block has no immediate dominator"))?;
            let j = blocks[idom].index();
            let mut k = blocks[upstart[i]].index();
            while j < k {
                // while idom(v) properly dominates u
                self.augment[k as usize].push(v);
                k = z[k as usize];
            }
        }
        Ok(())
    }

    /// Visit the node `vnode` of the dominator tree, a descendant of `qnode` (the root of the
    /// walk), and calculate which blocks are in the dominance frontier (`visitIncr`).
    ///
    /// The children are walked depth first, in order. Whether a child is marked is tested when
    /// the walk gets to it.
    fn visit_incr(&mut self, fd: &Funcdata, qnode: BlockId, vnode: BlockId) {
        struct Frame {
            node: usize,
            next_child: usize,
            descend: bool,
        }
        let blocks = &fd.graph.blocks;
        let j = blocks[qnode].index();
        let mut stack: Vec<Frame> = Vec::new();
        let enter = |this: &mut Heritage, i: usize| -> Frame {
            for n in 0..this.augment[i].len() {
                let v = this.augment[i][n];
                let idom = blocks[v].immed_dom().map_or(-1, |d| blocks[d].index());
                if idom < j {
                    // If idom(v) is strict ancestor of qnode
                    let k = blocks[v].index() as usize;
                    if this.flags[k] & hf::MERGED_NODE == 0 {
                        this.merge.push(v);
                        this.flags[k] |= hf::MERGED_NODE;
                    }
                    if this.flags[k] & hf::MARK_NODE == 0 {
                        // If v is not marked
                        this.flags[k] |= hf::MARK_NODE; // then mark it
                        this.pq.insert(v, this.depth[k]); // insert it into the queue
                    }
                } else {
                    break;
                }
            }
            Frame { node: i, next_child: 0, descend: this.flags[i] & hf::BOUNDARY_NODE == 0 }
        };
        let first = enter(self, blocks[vnode].index() as usize);
        stack.push(first);
        while let Some(top) = stack.last_mut() {
            let i = top.node;
            if top.descend && top.next_child < self.domchild[i].len() {
                let child = self.domchild[i][top.next_child];
                top.next_child += 1;
                let ci = blocks[child].index() as usize;
                if self.flags[ci] & hf::MARK_NODE == 0 {
                    // If the child is not marked
                    let frame = enter(self, ci);
                    stack.push(frame);
                }
            } else {
                stack.pop();
            }
        }
    }

    /// Calculate the blocks that should contain `MULTIEQUAL`s for one address range
    /// (`calcMultiequals`), the entry point of phi-node placement.
    ///
    /// `write` is the normalized list of written varnodes in the range. All refinement and
    /// guarding must already be done and the augmented dominator tree computed. Afterwards
    /// `merge` holds the blocks that need a `MULTIEQUAL`.
    fn calc_multiequals(&mut self, fd: &Funcdata, write: &[VarnodeId]) -> CoreResult<()> {
        self.pq.reset(self.maxdepth);
        self.merge.clear();

        // Place write blocks into the pq
        for &vn in write {
            let def = fd.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Written varnode has no op"))?;
            let bl = fd.graph.ir.obank[def].parent().ok_or_else(|| CoreError::low("Written varnode is not in a block"))?;
            let j = bidx(fd, bl);
            if self.flags[j] & hf::MARK_NODE != 0 {
                continue; // Already put in
            }
            self.pq.insert(bl, self.depth[j]); // Insert input node into priority queue
            self.flags[j] |= hf::MARK_NODE; // mark input node
        }
        if self.flags[0] & hf::MARK_NODE == 0 {
            // Make sure start node is in input
            let start = fd.graph.blocks.components(fd.graph.bblocks())[0];
            self.pq.insert(start, self.depth[0]);
            self.flags[0] |= hf::MARK_NODE;
        }

        while !self.pq.is_empty() {
            let Some(bl) = self.pq.extract() else { break }; // Extract the next block
            self.visit_incr(fd, bl, bl);
        }
        for f in &mut self.flags {
            *f &= !(hf::MARK_NODE | hf::MERGED_NODE); // Clear marks from nodes
        }
        Ok(())
    }

    // ---- renaming ----------------------------------------------------------------------------------------

    /// The block-entry half of the renaming algorithm (`renameRecurse` before the recursion):
    /// replace the free reads of the block with the top of the variable stack, push the writes,
    /// and fill the `MULTIEQUAL` inputs of the successors. Returns the written varnodes, which
    /// the caller pops when it leaves the block.
    fn rename_block(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        bl: BlockId,
        varstack: &mut HashMap<Address, Vec<VarnodeId>>,
    ) -> CoreResult<Vec<VarnodeId>> {
        let mut writelist: Vec<VarnodeId> = Vec::new(); // List varnodes that are written in this block
        let ops: Vec<OpId> = fd.graph.blocks.iter_ops(bl, &fd.graph.ir.obank).collect();
        for op in ops {
            if fd.graph.ir.obank[op].code() != OpCode::CpuiMultiequal {
                // First replace reads with top of stack
                for slot in 0..fd.graph.ir.obank[op].num_input() {
                    let Some(vnin) = fd.graph.ir.obank[op].input(slot) else { continue };
                    let v = &fd.graph.ir.vbank[vnin];
                    if v.is_heritage_known() {
                        continue; // not free
                    }
                    if !v.is_active_heritage() {
                        continue; // Not being heritaged this round
                    }
                    let (vaddr, vsize) = (v.addr(), v.size());
                    fd.graph.ir.vbank[vnin].clear_active_heritage();
                    let stack = varstack.entry(vaddr).or_default();
                    let mut vnnew;
                    if stack.is_empty() {
                        let n = fd.new_varnode(env, vsize, &vaddr, None)?;
                        vnnew = fd.set_input_varnode(env, n)?;
                        stack.push(vnnew);
                    } else {
                        vnnew = stack[stack.len() - 1];
                    }
                    // INDIRECTs and their op really happen AT SAME TIME
                    if let Some(def) = fd.graph.ir.vbank[vnnew].def() {
                        let dop = &fd.graph.ir.obank[def];
                        if dop.code() == OpCode::CpuiIndirect {
                            let iop = dop.input(1).ok_or_else(|| CoreError::low("INDIRECT has no target"))?;
                            if crate::decompiler::core::ir::op_from_iop_offset(fd.graph.ir.vbank[iop].offset()) == op {
                                if stack.len() == 1 {
                                    let n = fd.new_varnode(env, vsize, &vaddr, None)?;
                                    vnnew = fd.set_input_varnode(env, n)?;
                                    stack.insert(0, vnnew);
                                } else {
                                    vnnew = stack[stack.len() - 2];
                                }
                            }
                        }
                    }
                    fd.op_set_input(env, op, vnnew, slot)?;
                    if fd.graph.ir.vbank[vnin].has_no_descend() {
                        fd.delete_varnode(vnin)?;
                    }
                }
            }
            // Then push writes onto stack
            let Some(vnout) = fd.graph.ir.obank[op].output() else { continue };
            if !fd.graph.ir.vbank[vnout].is_active_heritage() {
                continue; // Not a normalized write
            }
            fd.graph.ir.vbank[vnout].clear_active_heritage();
            let vaddr = fd.graph.ir.vbank[vnout].addr();
            varstack.entry(vaddr).or_default().push(vnout); // Push write onto stack
            writelist.push(vnout);
        }
        for i in 0..fd.graph.blocks[bl].size_out() {
            let subbl = fd.graph.blocks[bl].out_block(i);
            let slot = fd.graph.blocks[bl].out_rev_index(i);
            let multiops: Vec<OpId> = fd
                .graph
                .blocks
                .iter_ops(subbl, &fd.graph.ir.obank)
                .take_while(|&o| fd.graph.ir.obank[o].code() == OpCode::CpuiMultiequal) // For each MULTIEQUAL
                .collect();
            for multiop in multiops {
                let vnin = fd.graph.ir.obank[multiop].input(slot).ok_or_else(|| CoreError::low("MULTIEQUAL has an empty slot"))?;
                if fd.graph.ir.vbank[vnin].is_heritage_known() {
                    continue;
                }
                let (vaddr, vsize) = (fd.graph.ir.vbank[vnin].addr(), fd.graph.ir.vbank[vnin].size());
                let stack = varstack.entry(vaddr).or_default();
                let vnnew;
                if stack.is_empty() {
                    let n = fd.new_varnode(env, vsize, &vaddr, None)?;
                    vnnew = fd.set_input_varnode(env, n)?;
                    stack.push(vnnew);
                } else {
                    vnnew = stack[stack.len() - 1];
                }
                fd.op_set_input(env, multiop, vnnew, slot)?;
                if fd.graph.ir.vbank[vnin].has_no_descend() {
                    fd.delete_varnode(vnin)?;
                }
            }
        }
        Ok(writelist)
    }

    /// Perform the renaming algorithm for the current set of address ranges (`rename`). Phi-node
    /// placement must already have happened.
    ///
    /// From the start block the dominator tree is walked depth first. At each block the ops are
    /// visited in execution order; as written varnodes are met, stacks (one per address) are
    /// updated so the current active varnode is always ready for any free varnode met next. All
    /// free varnodes are replaced with the right written varnode or become formal inputs.
    fn rename(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        struct Frame {
            bl: BlockId,
            writelist: Vec<VarnodeId>,
            next_child: usize,
        }
        let mut varstack: HashMap<Address, Vec<VarnodeId>> = HashMap::new();
        let root = *fd
            .graph
            .blocks
            .components(fd.graph.bblocks())
            .first()
            .ok_or_else(|| CoreError::low("Function has no basic blocks"))?;
        let writelist = Self::rename_block(fd, env, root, &mut varstack)?;
        let mut stack = vec![Frame { bl: root, writelist, next_child: 0 }];
        while let Some(top) = stack.last_mut() {
            let i = bidx(fd, top.bl);
            if top.next_child < self.domchild[i].len() {
                // Now we recurse to subtrees
                let child = self.domchild[i][top.next_child];
                top.next_child += 1;
                let writelist = Self::rename_block(fd, env, child, &mut varstack)?;
                stack.push(Frame { bl: child, writelist, next_child: 0 });
            } else {
                // Now we pop this blocks writes of the stack
                for &vnout in &top.writelist {
                    let vaddr = fd.graph.ir.vbank[vnout].addr();
                    if let Some(s) = varstack.get_mut(&vaddr) {
                        s.pop();
                    }
                }
                stack.pop();
            }
        }
        self.disjoint.clear();
        Ok(())
    }

    // ---- phi-node placement ------------------------------------------------------------------------------

    /// Perform phi-node placement for the current set of address ranges (`placeMultiequals`).
    /// `disjoint` is filled with all the free varnodes to be heritaged.
    fn place_multiequals(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let mut idx = 0;
        while idx < self.disjoint.len() {
            idx = self.place_range(fd, env, idx)? + 1;
        }
        self.merge.clear();
        Ok(())
    }

    /// Place the phi-nodes of the range at position `idx` of `disjoint`; returns the position of
    /// the last range that was processed (the range itself, or the last piece of its refinement).
    fn place_range(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, idx: usize) -> CoreResult<usize> {
        let mut idx = idx;
        let mut range = self.disjoint.get(idx);
        let mut col = Self::collect(fd, env.arch.spaces(), &mut range)?; // Collect reads/writes
        self.disjoint.set(idx, range);
        if range.size > 4 && col.maxsize < range.size {
            if let Some(refiter) = self.refinement(fd, env, idx, &col.read, &col.write, &col.input)? {
                idx = refiter;
                let mut range = self.disjoint.get(idx);
                col = Self::collect(fd, env.arch.spaces(), &mut range)?;
                self.disjoint.set(idx, range);
            }
        }
        let memrange = self.disjoint.get(idx);
        let size = memrange.size;
        if col.read.is_empty() {
            if col.write.is_empty() && col.input.is_empty() {
                return Ok(idx);
            }
            if env.arch.spaces().space(memrange.addr.space).space_type() == SpaceType::Internal || memrange.old_addresses() {
                return Ok(idx);
            }
        }
        if !col.remove.is_empty() {
            self.remove_revisited_markers(fd, env, &col.remove, memrange.addr, size)?;
        }
        Self::guard_input(fd, env, memrange.addr, size, &col.input)?;
        self.guard(fd, env, memrange.addr, size, memrange.new_addresses(), &mut col.read, &mut col.write)?;
        self.calc_multiequals(fd, &col.write)?; // Calculate where MULTIEQUALs go
        for i in 0..self.merge.len() {
            let bl = self.merge[i];
            let nin = fd.graph.blocks[bl].size_in();
            let start = fd.graph.blocks.get_start(bl);
            let multiop = fd.new_op(nin, start);
            let vnout = fd.new_varnode_out(env, size, &memrange.addr, multiop)?;
            fd.graph.ir.vbank[vnout].set_active_heritage();
            fd.op_set_opcode(multiop, OpCode::CpuiMultiequal); // Create each MULTIEQUAL
            for j in 0..nin {
                let vnin = fd.new_varnode(env, size, &memrange.addr, None)?;
                fd.op_set_input(env, multiop, vnin, j)?;
            }
            fd.op_insert_begin(multiop, bl)?; // Insert at beginning of block
        }
        Ok(idx)
    }

    // ---- the pass --------------------------------------------------------------------------------------------

    /// Perform one pass of heritage (`heritage`).
    ///
    /// From every address space that is active for this pass, free varnodes are collected and then
    /// fully integrated into SSA form: reads are connected to writes, inputs are identified and
    /// phi-nodes are placed.
    ///
    /// # Errors
    /// The control flow has no entry block, or the data-flow cannot be normalized (a free
    /// varnode with several reads, a join record that does not match, ...).
    pub fn heritage(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        if fd.take_restructure_request() {
            self.maxdepth = -1; // forceRestructure
        }
        if self.maxdepth == -1 {
            // Has a restructure been forced
            self.build_adt(fd)?;
        }

        self.process_joins(fd, env)?;
        let mut splitmanage = if self.pass == 0 {
            let mut manager = PreferSplitManager::new(env.arch.split_records().to_vec());
            manager.split(fd, env)?;
            Some(manager)
        } else {
            None
        };
        let mut reprocess_stack_count = 0;
        let mut stack_space: Option<SpaceId> = None;
        let mut free_stores: Vec<OpId> = Vec::new();
        for i in 0..self.infolist.len() {
            let Some(space) = self.infolist[i].space else { continue };
            if self.pass < self.infolist[i].delay {
                continue; // It is too soon to heritage this space
            }
            if self.infolist[i].has_call_placeholders {
                self.clear_stack_placeholders(fd, env, i)?;
            }

            if !self.infolist[i].load_guard_search {
                self.infolist[i].load_guard_search = true;
                if self.discover_indexed_stack_pointers(fd, env, space, &mut free_stores, true)? {
                    reprocess_stack_count += 1;
                    stack_space = Some(space);
                }
            }
            let mut needwarning = false;
            let mut warnvn: Option<VarnodeId> = None;
            let ids: Vec<VarnodeId> = {
                let vb = &fd.graph.ir.vbank;
                vb.loc_iter(vb.begin_loc_space(space), vb.end_loc_space(space, env.arch.spaces())).collect()
            };
            for vn in ids {
                let v = &fd.graph.ir.vbank[vn];
                if !v.is_written() && v.has_no_descend() && !v.is_unaffected() && !v.is_input() {
                    continue;
                }
                if v.is_write_mask() {
                    continue;
                }
                let (vaddr, vsize, vspace) = (v.addr(), v.size(), v.space());
                let (known, nodesc) = (v.is_heritage_known(), v.has_no_descend());
                let spaces = env.arch.spaces();
                let added = self.globaldisjoint.add(spaces, vaddr, vsize, self.pass);
                let deadremoved = self.infolist[i].deadremoved > 0;
                match added.intersect {
                    Intersect::SamePass => {
                        // All new location being heritaged, or intersecting with something new
                        self.disjoint.add(spaces, added.addr, added.extent.size, mem_range_flags::NEW_ADDRESSES);
                    }
                    Intersect::Contained => {
                        // If completely contained in range from previous pass
                        if known {
                            continue; // Don't heritage if we don't have to
                        }
                        if nodesc {
                            continue;
                        }
                        if !needwarning && deadremoved && !fd.is_jumptable_recovery_on() {
                            needwarning = true;
                            self.bump_deadcode_delay(fd, spaces, vspace);
                            warnvn = Some(vn);
                        }
                        self.disjoint.add(spaces, added.addr, added.extent.size, mem_range_flags::OLD_ADDRESSES);
                    }
                    Intersect::Partial => {
                        // Partially contained in old range, but may contain new stuff
                        self.disjoint.add(
                            spaces,
                            added.addr,
                            added.extent.size,
                            mem_range_flags::OLD_ADDRESSES | mem_range_flags::NEW_ADDRESSES,
                        );
                        if !needwarning && deadremoved && !fd.is_jumptable_recovery_on() {
                            // We should check if this varnode is tiled by previously heritaged
                            // ranges; assume that it is tiled and produced by merging
                            if known {
                                continue;
                            }
                            // In most cases, a truly new overlapping read will hit the
                            // bumpDeadcodeDelay either here or in the contained case
                            needwarning = true;
                            self.bump_deadcode_delay(fd, spaces, vspace);
                            warnvn = Some(vn);
                        }
                    }
                }
            }

            if needwarning && !self.infolist[i].warningissued {
                self.infolist[i].warningissued = true;
                let mut msg = String::from("Heritage AFTER dead removal. Example location: ");
                if let Some(warnvn) = warnvn {
                    let spaces = env.arch.spaces();
                    let v = &fd.graph.ir.vbank[warnvn];
                    v.print_raw_no_markup(spaces, env.arch.program(), &mut msg)?;
                    if let Some(&warnop) = v.descend().first() {
                        msg.push_str(" : ");
                        let werr = |_| CoreError::low("Failed to write a warning");
                        fd.graph.ir.obank[warnop].addr().print_raw(spaces, &mut msg).map_err(werr)?;
                    }
                }
                fd.warning_header(&msg);
            }
        }
        self.place_multiequals(fd, env)?;
        self.rename(fd, env)?;
        if reprocess_stack_count > 0 {
            if let Some(spc) = stack_space {
                self.reprocess_free_stores(fd, env, spc, &mut free_stores)?;
            }
        }
        self.analyze_new_load_guards(fd, env)?;
        self.handle_new_load_copies(fd, env)?;
        if let Some(manager) = splitmanage.as_mut() {
            manager.split_additional(fd, env)?;
        }
        self.pass += 1;
        Ok(())
    }
}
