//! All paths from a (putative) switch variable to the `BRANCHIND` (`PathMeld` of `jumptable.hh`).
//!
//! This is the container for intersecting paths during the construction of a jump-table model. It
//! holds every op from some starting varnode through all paths to a specific `BRANCHIND`; the
//! paths can split and rejoin. It also keeps track of the varnodes present on *all* paths, as these
//! are the potential switch variables for the model.
//!
//! The varnode marks `meld` uses in C++ are a local set here (see `docs/decompiler-shapes.md`,
//! D24a), so the graph is only read.

use std::collections::HashSet;

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{BlockId, IrGraph, OpId, PcodeOpNode, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

/// An op in the path set, linked to the point where the flow path to it split from the common
/// path (`PathMeld::RootedOp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RootedOp {
    op: OpId,
    /// The index, within `common_vn`, of the varnode at the split point.
    root_vn: i32,
}

/// All the paths from a putative switch variable to a `BRANCHIND` (`PathMeld`).
#[derive(Clone, Debug, Default)]
pub struct PathMeld {
    common_vn: Vec<VarnodeId>,
    op_meld: Vec<RootedOp>,
}

fn slot_vn(ir: &IrGraph, node: &PcodeOpNode) -> CoreResult<VarnodeId> {
    ir.obank[node.op].input(node.slot).ok_or_else(|| CoreError::low("Path op has a cleared input"))
}

impl PathMeld {
    /// An empty container.
    pub fn new() -> PathMeld {
        PathMeld::default()
    }

    /// Copy paths from another container (`set(const PathMeld &)`).
    pub fn set_from(&mut self, op2: &PathMeld) {
        self.common_vn = op2.common_vn.clone();
        self.op_meld = op2.op_meld.clone();
    }

    /// Initialize to a single path, given as the edges in reverse execution order
    /// (`set(const vector<PcodeOpNode> &)`).
    ///
    /// # Errors
    /// An op of the path has a cleared input slot.
    pub fn set_path(&mut self, ir: &IrGraph, path: &[PcodeOpNode]) -> CoreResult<()> {
        for (i, node) in path.iter().enumerate() {
            let vn = slot_vn(ir, node)?;
            self.op_meld.push(RootedOp { op: node.op, root_vn: i as i32 });
            self.common_vn.push(vn);
        }
        Ok(())
    }

    /// Initialize to a single node "path" of one op and one varnode (`set(PcodeOp *,Varnode *)`).
    pub fn set_single(&mut self, op: OpId, vn: VarnodeId) {
        self.common_vn.push(vn);
        self.op_meld.push(RootedOp { op, root_vn: 0 });
    }

    /// Append a new set of paths. The new paths must start at the common end-point of the paths
    /// in `self`: the melded set then starts at the original common start point of `self`,
    /// flows through the old common end-point, and ends at the new common end-point (`append`).
    pub fn append(&mut self, op2: &PathMeld) {
        self.common_vn.splice(0..0, op2.common_vn.iter().copied());
        self.op_meld.splice(0..0, op2.op_meld.iter().copied());
        // Renumber all the rootVn refs to varnodes we have moved
        for r in &mut self.op_meld[op2.op_meld.len()..] {
            r.root_vn += op2.common_vn.len() as i32;
        }
    }

    /// Clear to an empty container (`clear`).
    pub fn clear(&mut self) {
        self.common_vn.clear();
        self.op_meld.clear();
    }

    /// The number of varnodes common to all paths (`numCommonVarnode`).
    pub fn num_common_varnode(&self) -> usize {
        self.common_vn.len()
    }

    /// The number of ops across all paths (`numOps`).
    pub fn num_ops(&self) -> usize {
        self.op_meld.len()
    }

    /// The `i`-th common varnode (`getVarnode`).
    pub fn varnode(&self, i: usize) -> VarnodeId {
        self.common_vn[i]
    }

    /// The split point of the `i`-th op: the common varnode it branched off from
    /// (`getOpParent`).
    pub fn op_parent(&self, i: usize) -> VarnodeId {
        self.common_vn[self.op_meld[i].root_vn as usize]
    }

    /// The `i`-th op (`getOp`).
    pub fn op(&self, i: usize) -> OpId {
        self.op_meld[i].op
    }

    /// All the ops, in `getOp` order: the list that `EmulateFunction::emulate_path` runs.
    pub fn ops(&self) -> Vec<OpId> {
        self.op_meld.iter().map(|r| r.op).collect()
    }

    /// The earliest (as in executed first) op that has the `pos`-th common varnode as input
    /// (`getEarliestOp`).
    pub fn earliest_op(&self, pos: usize) -> Option<OpId> {
        self.op_meld.iter().rev().find(|r| r.root_vn == pos as i32).map(|r| r.op)
    }

    /// Does a `LOAD` define a varnode of the common path before position `i`
    /// (`isLoadInPath`)?
    pub fn is_load_in_path(&self, ir: &IrGraph, i: usize) -> bool {
        self.common_vn[..i].iter().rev().any(|&vn| {
            let v = &ir.vbank[vn];
            v.is_written() && v.def().is_some_and(|d| ir.obank[d].code() == OpCode::CpuiLoad)
        })
    }

    /// Is the container empty (`empty`)?
    pub fn is_empty(&self) -> bool {
        self.common_vn.is_empty()
    }

    /// The ops that `markPaths(true, start_varnode)` marks: every op up to the one that reads
    /// the common varnode `start_varnode` (the last op with that root), in `getOp` order.
    pub fn path_ops(&self, start_varnode: usize) -> Vec<OpId> {
        match self.op_meld.iter().rposition(|r| r.root_vn == start_varnode as i32) {
            Some(start) => self.op_meld[..=start].iter().map(|r| r.op).collect(),
            None => Vec::new(),
        }
    }

    /// Calculate the intersection of the new path's varnodes, `marks`, with the common path. The
    /// old path is replaced with the intersection, and the map from the index of each old varnode
    /// to its index in the new path is returned; a varnode not in the intersection maps to the
    /// next earlier varnode that is, or -1 (`internalIntersect`).
    fn internal_intersect(&mut self, marks: &mut HashSet<VarnodeId>) -> Vec<i32> {
        let mut new_vn: Vec<VarnodeId> = Vec::new();
        let mut parent_map: Vec<i32> = Vec::with_capacity(self.common_vn.len());
        for &vn in &self.common_vn {
            if marks.remove(&vn) {
                // A previously marked varnode is in both lists
                parent_map.push(new_vn.len() as i32);
                new_vn.push(vn);
            } else {
                parent_map.push(-1);
            }
        }
        self.common_vn = new_vn;
        let mut last_intersect = -1;
        for v in parent_map.iter_mut().rev() {
            if *v == -1 {
                // Fill in varnodes that are cut out of the intersection with the next earliest
                // varnode that is in it
                *v = last_intersect;
            } else {
                last_intersect = *v;
            }
        }
        parent_map
    }

    /// Meld the ops of a new path into this container, keeping execution order. Each op, old or
    /// new, has its split point from the common path recalculated. Ops that split (use a varnode
    /// not in the intersection) and do not rejoin are removed. If splitting ops cannot be ordered
    /// with the existing meld, there is a new cut point, which is returned (`meldOps`).
    fn meld_ops(&mut self, ir: &IrGraph, path: &[PcodeOpNode], cut_off: usize, parent_map: &[i32]) -> Option<i32> {
        // First update the roots with the new intersection information
        let old: Vec<(Option<OpId>, i32)> = std::mem::take(&mut self.op_meld)
            .into_iter()
            .map(|r| {
                let pos = parent_map[r.root_vn as usize];
                if pos == -1 {
                    (None, r.root_vn) // Op split but did not rejoin
                } else {
                    (Some(r.op), pos)
                }
            })
            .collect();

        // Do a merge sort, keeping ops in execution order
        let mut new_meld: Vec<RootedOp> = Vec::new();
        let mut cur_root: i32 = -1;
        let mut meld_pos = 0usize; // Ops moved from the old meld into the new one
        let mut last_block: Option<BlockId> = None;
        for node in &path[..cut_off] {
            let op = node.op; // Current op in the new path
            let op_parent = ir.obank[op].parent();
            let mut cur_op: Option<OpId> = None;
            while meld_pos < old.len() {
                let Some(trial_op) = old[meld_pos].0 else {
                    meld_pos += 1;
                    continue;
                };
                let trial_parent = ir.obank[trial_op].parent();
                if trial_parent != op_parent {
                    if op_parent == last_block {
                        cur_op = None; // op comes AFTER trialOp
                        break;
                    } else if trial_parent != last_block {
                        // Both trialOp and op come from different blocks that are not the
                        // lastBlock: force truncatePath at (and above) this op
                        let res = old[meld_pos].1;
                        self.op_meld = new_meld; // Take what we've melded so far
                        return Some(res); // return the new cutpoint
                    }
                } else if ir.obank[trial_op].order() <= ir.obank[op].order() {
                    cur_op = Some(trial_op); // op is equal to or comes later than trialOp
                    break;
                }
                last_block = trial_parent;
                new_meld.push(RootedOp { op: trial_op, root_vn: old[meld_pos].1 }); // Move the old op
                cur_root = old[meld_pos].1;
                meld_pos += 1;
            }
            if cur_op == Some(op) {
                new_meld.push(RootedOp { op, root_vn: old[meld_pos].1 });
                cur_root = old[meld_pos].1;
                meld_pos += 1;
            } else {
                new_meld.push(RootedOp { op, root_vn: cur_root });
            }
            last_block = op_parent;
        }
        self.op_meld = new_meld;
        None
    }

    /// Truncate all paths at the given new varnode (an index into the common list): every
    /// varnode and op that executes before the new cut point is removed (`truncatePaths`).
    fn truncate_paths(&mut self, cut_point: i32) {
        while self.op_meld.len() > 1 {
            if self.op_meld.last().is_some_and(|r| r.root_vn < cut_point) {
                break; // If we see an op using a varnode earlier than the cut point, keep it
            }
            self.op_meld.pop(); // Otherwise cut the op
        }
        self.common_vn.truncate(cut_point.max(0) as usize); // The intersection is ordered
    }

    /// Add a new path, recalculating the set of varnodes common to all paths. Paths are trimmed so
    /// that any path that splits from the common intersection must eventually rejoin. `path` is
    /// the edges in reverse execution order and is cut to the part that touches the intersection
    /// (`meld`).
    ///
    /// # Errors
    /// An op of the path has a cleared input slot.
    pub fn meld(&mut self, ir: &IrGraph, path: &mut Vec<PcodeOpNode>) -> CoreResult<()> {
        // Mark the varnodes in the new path, so it is easy to see the intersection
        let mut marks: HashSet<VarnodeId> = HashSet::new();
        for node in path.iter() {
            marks.insert(slot_vn(ir, node)?);
        }
        let parent_map = self.internal_intersect(&mut marks);
        let mut cut_off: i32 = -1;

        // Calculate where the cutoff point is in the new path
        for (i, node) in path.iter().enumerate() {
            let vn = slot_vn(ir, node)?;
            if !marks.remove(&vn) {
                // If the mark is already cleared, we know it is in the intersection
                cut_off = i as i32 + 1; // Cut-off must at least be past this vn
            }
        }
        let cut = cut_off.max(0) as usize;
        let new_cutoff = self.meld_ops(ir, path, cut, &parent_map); // Given the cutoff, meld in the new ops
        if let Some(c) = new_cutoff {
            // If not all ops could be ordered, cut off at the point where we couldn't
            self.truncate_paths(c);
        }
        path.truncate(cut);
        Ok(())
    }
}
