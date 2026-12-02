//! Selecting unstructured edges by tracing the DAG of a control-flow graph (`blockaction.hh/.cc`:
//! `TraceDAG`, `BranchPoint`, `BlockTrace`, `BadEdgeScore`).
//!
//! With the exception of the back edges of loops, structured code tends to form a directed acyclic
//! graph. Within it every building block of structured code has a single entry node and at most
//! one exit block. Given root points, [`TraceDAG`] traces edges with that structure: paths can
//! split at any node, starting a new *active* branch point, but a branch point is *retired* only
//! when all the paths out of it either terminate or come back together at the same node. The
//! edges traversed between a retired branch point's start and end are likely structurable. After
//! pushing the traces as far as possible, any active edge left over is a candidate for an
//! unstructured branch, and the best candidate is chosen, recorded in the list of *likely gotos*
//! and removed, and tracing continues.
//!
//! The trace can be restricted to a loop body by taking the loop head as root and the loop tail as
//! finish block, after marking the edges that leave the loop with
//! [`LoopBody::set_exit_marks`](super::loop_body::LoopBody::set_exit_marks).
//!
//! # Shape
//!
//! C++ links `BranchPoint`s and `BlockTrace`s by pointer in both directions (`parent`, `top`,
//! `derivedbp`, `paths`) and keeps iterators into the `activetrace` list. Here both kinds are
//! records in two `Vec`s of this struct, named by `usize`; a trace the C++ `delete`s is just no
//! longer referenced. `activetrace` is a `Vec<usize>` of trace ids and `current_activeiter` an
//! index into it. Every place the C++ takes `trace->activeiter` or `begin()` after the list has
//! changed recomputes the position, which is what the C++ iterator denotes.

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{BlockArena, BlockId};

use super::loop_body::FloatingEdge;

/// `BlockTrace::f_active`: the trace is active.
const F_ACTIVE: u32 = 1;
/// `BlockTrace::f_terminal`: all paths from this point exit without merging back to the parent.
const F_TERMINAL: u32 = 2;

/// A node of the control-flow graph with several outgoing edges in the DAG (`BranchPoint`).
#[derive(Clone, Debug)]
struct BranchPoint {
    /// The parent branch point along which this is only one path.
    parent: Option<usize>,
    /// Index (of the out edge from the parent) of the path along which this lies.
    pathout: i32,
    /// The block that embodies the branch point; `None` for the virtual root.
    top: Option<BlockId>,
    /// The trace for each possible path out of this point.
    paths: Vec<usize>,
    /// Depth of the branch point from the root.
    depth: i32,
    /// A mark used while computing distances.
    ismark: bool,
}

/// A trace of a single path out of a branch point (`BlockTrace`).
#[derive(Clone, Debug)]
struct BlockTrace {
    flags: u32,
    /// The parent branch point for which this is a path.
    top: usize,
    /// Index of the out edge for this path (relative to the parent branch point).
    pathout: i32,
    /// The node currently being traversed along this path from the decision point.
    bottom: Option<BlockId>,
    /// The next node this trace will try to push into.
    destnode: Option<BlockId>,
    /// If more than 1, the edge to `destnode` is "virtual", representing several edges coming together.
    edgelump: i32,
    /// The branch point this trace opens into.
    derivedbp: Option<usize>,
}

impl BlockTrace {
    fn is_active(&self) -> bool {
        self.flags & F_ACTIVE != 0
    }

    fn is_terminal(&self) -> bool {
        self.flags & F_TERMINAL != 0
    }
}

/// A record scoring a trace for suitability as an unstructured branch (`BadEdgeScore`).
#[derive(Clone, Copy, Debug)]
struct BadEdgeScore {
    /// Putative exit block for the trace.
    exitproto: BlockId,
    /// The active trace being considered.
    trace: usize,
    /// Minimum distance crossed by this and any other trace sharing the same exit block.
    distance: i32,
    /// 1 if the trace destination has no exit, 0 otherwise.
    terminal: i32,
    /// Number of active traces with the same branch point and exit as this.
    siblingedge: i32,
}

/// Algorithm for selecting unstructured edges based on the DAG (`TraceDAG`).
#[derive(Debug)]
pub struct TraceDAG<'a> {
    likelygoto: &'a mut Vec<FloatingEdge>,
    rootlist: Vec<BlockId>,
    bps: Vec<BranchPoint>,
    traces: Vec<BlockTrace>,
    activecount: usize,
    missedactivecount: usize,
    activetrace: Vec<usize>,
    current_activeiter: usize,
    finishblock: Option<BlockId>,
}

impl<'a> TraceDAG<'a> {
    /// Prepare for a new trace using the provided storage for the likely unstructured edges that
    /// will be discovered.
    pub fn new(likelygoto: &'a mut Vec<FloatingEdge>) -> TraceDAG<'a> {
        TraceDAG {
            likelygoto,
            rootlist: Vec::new(),
            bps: Vec::new(),
            traces: Vec::new(),
            activecount: 0,
            missedactivecount: 0,
            activetrace: Vec::new(),
            current_activeiter: 0,
            finishblock: None,
        }
    }

    /// Add a root block to the trace (`addRoot`).
    pub fn add_root(&mut self, root: BlockId) {
        self.rootlist.push(root);
    }

    /// Mark an exit point not to trace beyond (`setFinishBlock`).
    pub fn set_finish_block(&mut self, bl: BlockId) {
        self.finishblock = Some(bl);
    }

    // ---- branch points -------------------------------------------------------------------------

    /// The (unique) virtual root branch point.
    fn new_root_branch(&mut self) -> usize {
        self.bps.push(BranchPoint {
            parent: None,
            pathout: -1,
            top: None,
            paths: Vec::new(),
            depth: 0,
            ismark: false,
        });
        self.bps.len() - 1
    }

    /// A branch point at the destination of `parenttrace`, with a trace for each DAG out edge of it
    /// (`BranchPoint(BlockTrace *)` and `createTraces`).
    fn new_branch(&mut self, arena: &BlockArena, parenttrace: usize) -> usize {
        let pt = &self.traces[parenttrace];
        let parent = pt.top;
        let top = pt.destnode;
        let bp = self.bps.len();
        self.bps.push(BranchPoint {
            parent: Some(parent),
            pathout: pt.pathout,
            top,
            paths: Vec::new(),
            depth: self.bps[parent].depth + 1,
            ismark: false,
        });
        let topbl = top.expect("branch point at a missing node");
        for i in 0..arena[topbl].size_out() {
            if !arena[topbl].is_loop_dag_out(i) {
                continue;
            }
            let po = self.bps[bp].paths.len() as i32;
            self.traces.push(BlockTrace {
                flags: 0,
                top: bp,
                pathout: po,
                bottom: Some(topbl),
                destnode: Some(arena[topbl].out_block(i)),
                edgelump: 1,
                derivedbp: None,
            });
            let t = self.traces.len() - 1;
            self.bps[bp].paths.push(t);
        }
        bp
    }

    /// Mark the path from the branch point up to the root, toggling each mark (`markPath`).
    fn mark_path(&mut self, bp: usize) {
        let mut cur = Some(bp);
        while let Some(c) = cur {
            self.bps[c].ismark = !self.bps[c].ismark;
            cur = self.bps[c].parent;
        }
    }

    /// The number of edges from `bp` up to the common ancestor with `op2` plus the number of edges
    /// down to `op2` (`distance`). Assumes the path from `bp` to the root is marked.
    fn distance(&self, bp: usize, op2: usize) -> i32 {
        let depth = self.bps[bp].depth;
        let mut cur = Some(op2);
        while let Some(c) = cur {
            if self.bps[c].ismark {
                // Found the common ancestor
                return (depth - self.bps[c].depth) + (self.bps[op2].depth - self.bps[c].depth);
            }
            cur = self.bps[c].parent;
        }
        depth + self.bps[op2].depth + 1
    }

    // ---- active list ---------------------------------------------------------------------------

    fn insert_active(&mut self, trace: usize) {
        self.activetrace.push(trace);
        self.traces[trace].flags |= F_ACTIVE;
        self.activecount += 1;
    }

    fn remove_active(&mut self, trace: usize) {
        if let Some(pos) = self.activetrace.iter().position(|&t| t == trace) {
            self.activetrace.remove(pos);
        }
        self.traces[trace].flags &= !F_ACTIVE;
        self.activecount -= 1;
    }

    fn active_pos(&self, trace: usize) -> usize {
        self.activetrace.iter().position(|&t| t == trace).expect("trace is active")
    }

    // ---- the algorithm -------------------------------------------------------------------------

    /// Add the trace to the list of potential unstructured edges, then patch up the
    /// branch point/trace/pathout hierarchy (`removeTrace`).
    fn remove_trace(&mut self, arena: &mut BlockArena, trace: usize) {
        let (bottom, destnode, edgelump) = {
            let t = &self.traces[trace];
            (t.bottom, t.destnode, t.edgelump)
        };
        // Record that we should now treat this edge like goto
        if let (Some(b), Some(d)) = (bottom, destnode) {
            self.likelygoto.push(FloatingEdge::new(b, d)); // Create goto record
            let vc = arena[d].visit_count();
            arena[d].set_visit_count(vc + edgelump); // Ignore edge(s)
        }
        let parentbp = self.traces[trace].top;
        if bottom != self.bps[parentbp].top {
            // If trace has moved past the root branch, we can treat trace as terminal
            let t = &mut self.traces[trace];
            t.flags |= F_TERMINAL;
            t.bottom = None;
            t.destnode = None;
            t.edgelump = 0;
            return; // Do NOT remove from active list
        }
        // Otherwise we need to actually remove the path from the branch point as the root branch
        // will be marked as a goto
        self.remove_active(trace); // The trace will no longer be active
        let size = self.bps[parentbp].paths.len();
        let start = (self.traces[trace].pathout + 1) as usize;
        for i in start..size {
            // Move every trace above -trace-s pathout down one slot
            let moved = self.bps[parentbp].paths[i];
            self.traces[moved].pathout -= 1; // Correct the trace's pathout
            if let Some(d) = self.traces[moved].derivedbp {
                self.bps[d].pathout -= 1; // Correct any derived branch point's pathout
            }
            self.bps[parentbp].paths[i - 1] = moved;
        }
        self.bps[parentbp].paths.pop(); // Remove the vacated slot
    }

    /// For each trace of a group that goes to the same exit point, calculate the minimum distance
    /// between it and any other trace of the group (`processExitConflict`).
    fn process_exit_conflict(&mut self, scores: &mut [BadEdgeScore]) {
        let n = scores.len();
        for s in 0..n {
            let startbp = self.traces[scores[s].trace].top;
            if s + 1 < n {
                self.mark_path(startbp); // Mark path to root, so we can find common ancestors easily
                for it in s + 1..n {
                    let itbp = self.traces[scores[it].trace].top;
                    if startbp == itbp {
                        // Edge coming from same branch point
                        scores[s].siblingedge += 1;
                        scores[it].siblingedge += 1;
                    }
                    let dist = self.distance(startbp, itbp);
                    // Distance is symmetric with respect to the pair of traces, update the minimum
                    // for both
                    if scores[s].distance == -1 || scores[s].distance > dist {
                        scores[s].distance = dist;
                    }
                    if scores[it].distance == -1 || scores[it].distance > dist {
                        scores[it].distance = dist;
                    }
                }
                self.mark_path(startbp); // Unmark the path
            }
        }
    }

    /// `true` if score `a` is LESS likely to be the bad edge than `b` (`compareFinal`).
    fn compare_final(&self, a: &BadEdgeScore, b: &BadEdgeScore) -> bool {
        if a.siblingedge != b.siblingedge {
            return b.siblingedge < a.siblingedge; // A bigger sibling edge is less likely to be the bad edge
        }
        // A sibling edge is more important than a terminal edge. Terminal edges have the most
        // effect on node-joined returns, which usually doesn't happen on a switch edge, whereas
        // switches frequently exit to a terminal node
        if a.terminal != b.terminal {
            return a.terminal < b.terminal;
        }
        if a.distance != b.distance {
            return a.distance < b.distance; // Less distance between branch points means less likely to be bad
        }
        // Less depth means less likely to be bad
        self.bps[self.traces[a.trace].top].depth < self.bps[self.traces[b.trace].top].depth
    }

    /// The grouping order of scores (`BadEdgeScore::operator<`): by exit block, then branch point,
    /// then path.
    fn score_order(&self, arena: &BlockArena, a: &BadEdgeScore, b: &BadEdgeScore) -> std::cmp::Ordering {
        let ai = arena[a.exitproto].index();
        let bi = arena[b.exitproto].index();
        ai.cmp(&bi) // Sort on exit block being traced to
            .then_with(|| {
                // Then sort on branch point being traced from
                let top_index = |s: &BadEdgeScore| {
                    self.bps[self.traces[s.trace].top].top.map_or(-1, |t| arena[t].index())
                };
                top_index(a).cmp(&top_index(b))
            })
            .then_with(|| self.traces[a.trace].pathout.cmp(&self.traces[b.trace].pathout)) // Then on the branch taken
    }

    /// Run through the active traces, annotate them with a [`BadEdgeScore`], then select the one
    /// that is the most likely candidate for an unstructured edge (`selectBadEdge`).
    fn select_bad_edge(&mut self, arena: &BlockArena) -> Option<usize> {
        let mut scores: Vec<BadEdgeScore> = Vec::new();
        for &t in &self.activetrace {
            let tr = &self.traces[t];
            if tr.is_terminal() {
                continue;
            }
            if self.bps[tr.top].top.is_none() && tr.bottom.is_none() {
                continue; // Never remove virtual edges
            }
            let dest = tr.destnode?;
            scores.push(BadEdgeScore {
                exitproto: dest,
                trace: t,
                distance: -1,
                siblingedge: 0,
                terminal: i32::from(arena[dest].size_out() == 0),
            });
        }
        if scores.is_empty() {
            return None;
        }
        // `list::sort` is stable
        let this = &*self;
        scores.sort_by(|a, b| this.score_order(arena, a, b));

        let mut start = 0;
        let mut curbl = scores[0].exitproto;
        let mut samenodecount = 1;
        for i in 1..scores.len() {
            // Find traces to the same exitblock
            if curbl == scores[i].exitproto {
                samenodecount += 1; // Count another trace to the same exit
            } else {
                // A new exit node
                if samenodecount > 1 {
                    self.process_exit_conflict(&mut scores[start..i]);
                }
                curbl = scores[i].exitproto;
                start = i;
                samenodecount = 1;
            }
        }
        if samenodecount > 1 {
            // Process possible final group of traces exiting to same block
            let n = scores.len();
            self.process_exit_conflict(&mut scores[start..n]);
        }

        let mut max = 0;
        for i in 1..scores.len() {
            if self.compare_final(&scores[max], &scores[i]) {
                max = i;
            }
        }
        Some(scores[max].trace)
    }

    /// Verify the trace can push into the next node (`checkOpen`): a node can be opened only if
    /// all its incoming edges have been traced.
    fn check_open(&self, arena: &BlockArena, trace: usize) -> bool {
        let t = &self.traces[trace];
        if t.is_terminal() {
            return false; // Already been opened
        }
        let mut isroot = false;
        if self.bps[t.top].depth == 0 {
            if t.bottom.is_none() {
                return true; // Artificial root can always open its first level (edge is not real edge)
            }
            isroot = true;
        }
        let Some(bl) = t.destnode else { return false };
        if Some(bl) == self.finishblock && !isroot {
            return false; // If there is a designated exit, only the root can open it
        }
        let ignore = t.edgelump + arena[bl].visit_count();
        let mut count = 0;
        for i in 0..arena[bl].size_in() {
            if arena[bl].is_loop_dag_in(i) {
                count += 1;
                if count > ignore {
                    return false;
                }
            }
        }
        true
    }

    /// Given that a trace can be opened into its next node, create a new branch point there with
    /// new sub-traces (`openBranch`). Returns the position in the active list to continue from.
    fn open_branch(&mut self, arena: &BlockArena, parent: usize) -> usize {
        let newbranch = self.new_branch(arena, parent);
        self.traces[parent].derivedbp = Some(newbranch);
        if self.bps[newbranch].paths.is_empty() {
            // No new traces, return immediately to parent trace
            self.traces[parent].derivedbp = None;
            let t = &mut self.traces[parent];
            t.flags |= F_TERMINAL; // marking it as terminal
            t.bottom = None;
            t.destnode = None;
            t.edgelump = 0;
            return self.active_pos(parent);
        }
        self.remove_active(parent);
        let paths = self.bps[newbranch].paths.clone();
        for &p in &paths {
            self.insert_active(p);
        }
        self.active_pos(paths[0])
    }

    /// For the given trace, make sure all sibling traces from its branch point either terminate or
    /// flow to the same node (`checkRetirement`). If so, return `Some(exit)` where `exit` is that
    /// node (if there is one).
    fn check_retirement(&self, trace: usize) -> Option<Option<BlockId>> {
        if self.traces[trace].pathout != 0 {
            return None; // Only check, if this is the first sibling
        }
        let bp = &self.bps[self.traces[trace].top];
        if bp.depth == 0 {
            // Special conditions for retirement of root branch point
            for &t in &bp.paths {
                let cur = &self.traces[t];
                if !cur.is_active() || !cur.is_terminal() {
                    return None; // All root paths must be terminal
                }
            }
            return Some(None);
        }
        let mut outblock: Option<BlockId> = None;
        for &t in &bp.paths {
            let cur = &self.traces[t];
            if !cur.is_active() {
                return None;
            }
            if cur.is_terminal() {
                continue;
            }
            if outblock == cur.destnode {
                continue;
            }
            if outblock.is_some() {
                return None;
            }
            outblock = cur.destnode;
        }
        Some(outblock)
    }

    /// Retire a branch point, updating its parent trace (`retireBranch`): all its traces leave the
    /// active list, and the parent trace is marked as having reached the exit point. Returns the
    /// position in the active list to continue from.
    fn retire_branch(&mut self, bp: usize, exitblock: Option<BlockId>) -> usize {
        let mut edgeout_bl: Option<BlockId> = None;
        let mut edgelump_sum = 0;
        for i in 0..self.bps[bp].paths.len() {
            let curtrace = self.bps[bp].paths[i];
            if !self.traces[curtrace].is_terminal() {
                edgelump_sum += self.traces[curtrace].edgelump;
                if edgeout_bl.is_none() {
                    edgeout_bl = self.traces[curtrace].bottom;
                }
            }
            self.remove_active(curtrace); // Child traces are complete and no longer active
        }
        if self.bps[bp].depth == 0 {
            return 0; // If this is the root block, this is all there is to do
        }
        if let Some(parent) = self.bps[bp].parent {
            let parenttrace = self.bps[parent].paths[self.bps[bp].pathout as usize];
            self.traces[parenttrace].derivedbp = None; // Derived branch point is gone
            let t = &mut self.traces[parenttrace];
            if edgeout_bl.is_none() {
                // If all traces were terminal
                t.flags |= F_TERMINAL;
                t.bottom = None;
                t.destnode = None;
                t.edgelump = 0;
            } else {
                t.bottom = edgeout_bl;
                t.destnode = exitblock;
                t.edgelump = edgelump_sum;
            }
            self.insert_active(parenttrace); // Parent trace gets re-activated
            return self.active_pos(parenttrace);
        }
        0
    }

    /// Clear the visit count of any block this trace modified: it is only changed in
    /// [`remove_trace`](Self::remove_trace) whenever an edge goes in the likely-goto list.
    fn clear_visit_count(&mut self, arena: &mut BlockArena) {
        for e in self.likelygoto.iter() {
            arena[e.bottom()].set_visit_count(0);
        }
    }

    /// Create the initial (virtual) branch point and a trace for each root block (`initialize`).
    pub fn initialize(&mut self) {
        let root = self.new_root_branch(); // A virtual branch point for all entry points
        for i in 0..self.rootlist.len() {
            // Find the entry points
            let po = self.bps[root].paths.len() as i32;
            self.traces.push(BlockTrace {
                flags: 0,
                top: root,
                pathout: po,
                bottom: None,
                destnode: Some(self.rootlist[i]),
                edgelump: 1,
                derivedbp: None,
            });
            let t = self.traces.len() - 1;
            self.bps[root].paths.push(t);
            self.insert_active(t);
        }
    }

    /// From the root branch point, recursively push the trace (`pushBranches`). At any point where
    /// pushing is no longer possible, select an appropriate edge to remove and add it to the list
    /// of likely unstructured edges, then continue pushing the trace.
    ///
    /// # Errors
    /// The trace is stuck and no active trace can be chosen as the unstructured one.
    pub fn push_branches(&mut self, arena: &mut BlockArena) -> CoreResult<()> {
        self.current_activeiter = 0;
        self.missedactivecount = 0;
        while self.activecount > 0 {
            if self.current_activeiter >= self.activetrace.len() {
                self.current_activeiter = 0;
            }
            let curtrace = self.activetrace[self.current_activeiter];
            if self.missedactivecount >= self.activecount {
                // Could not push any trace further, so we pick an edge to be unstructured
                let badtrace = self
                    .select_bad_edge(arena)
                    .ok_or_else(|| CoreError::low("Could not select an unstructured edge while tracing"))?;
                self.remove_trace(arena, badtrace); // destroy the trace
                self.current_activeiter = 0;
                self.missedactivecount = 0;
            } else if let Some(exitblock) = self.check_retirement(curtrace) {
                let top = self.traces[curtrace].top;
                self.current_activeiter = self.retire_branch(top, exitblock);
                self.missedactivecount = 0;
            } else if self.check_open(arena, curtrace) {
                self.current_activeiter = self.open_branch(arena, curtrace);
                self.missedactivecount = 0;
            } else {
                self.missedactivecount += 1;
                self.current_activeiter += 1;
            }
        }
        self.clear_visit_count(arena);
        Ok(())
    }
}
