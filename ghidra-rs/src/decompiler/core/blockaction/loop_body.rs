//! Loops of a control-flow graph (`blockaction.hh/.cc`: `FloatingEdge`, `LoopBody`).
//!
//! A [`LoopBody`] describes one loop by its *head* (the entry point) and its *tails*, the nodes
//! with a back edge into the head (Tarjan's definition, which assumes the graph has no
//! irreducible edges left). The structuring algorithm keeps one per loop, orders them by nesting
//! depth, and uses their exit edges as the preferred candidates for unstructured branches.
//!
//! C++ keeps the loops in a `list<LoopBody>` and refers to them by pointer (`immed_container`,
//! the `looporder` array). Here the loops live in one `Vec<LoopBody>` that is never reordered or
//! shrunk, a loop is named by its position in it (`usize`), and the C++ list order and `looporder`
//! are separate `Vec<usize>`s held by the caller. The functions that read a second loop of the
//! collection take the whole slice and the index of the loop they act on.

use crate::decompiler::core::ir::{BlockArena, BlockId};

/// An edge held while the underlying graph is being collapsed (`FloatingEdge`).
///
/// The original nodes that define the end points of the edge may get collapsed into larger
/// blocks, but the edge may still exist between the higher level components; the current form
/// of the edge is found again with [`get_current_edge`](Self::get_current_edge).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloatingEdge {
    top: BlockId,
    bottom: BlockId,
}

impl FloatingEdge {
    /// An edge between two blocks.
    pub fn new(top: BlockId, bottom: BlockId) -> FloatingEdge {
        FloatingEdge { top, bottom }
    }

    /// The starting block of the edge, as of the last update (`getTop`).
    pub fn top(&self) -> BlockId {
        self.top
    }

    /// The ending block of the edge, as of the last update (`getBottom`).
    pub fn bottom(&self) -> BlockId {
        self.bottom
    }

    /// The current form of the edge (`getCurrentEdge`): the top block and the index of the out
    /// edge, with both end points moved up through the collapse hierarchy to be components of
    /// `graph`. `None` if the end points have been collapsed together, so the edge no longer
    /// exists.
    pub fn get_current_edge(&mut self, arena: &BlockArena, graph: BlockId) -> Option<(BlockId, usize)> {
        self.top = climb(arena, self.top, graph)?; // Move up through collapse hierarchy
        self.bottom = climb(arena, self.bottom, graph)?;
        let outedge = arena[self.top].out_index_of(self.bottom)?; // Edge does not exist (any longer)
        Some((self.top, outedge))
    }
}

/// Move up through the parents of `bl` until a component of `graph` is reached (`None` if `bl`
/// is not below `graph`).
fn climb(arena: &BlockArena, mut bl: BlockId, graph: BlockId) -> Option<BlockId> {
    while arena[bl].parent() != Some(graph) {
        bl = arena[bl].parent()?;
    }
    Some(bl)
}

/// A description of the body of a loop (`LoopBody`).
#[derive(Clone, Debug)]
pub struct LoopBody {
    head: Option<BlockId>,
    tails: Vec<BlockId>,
    depth: i32,
    uniquecount: usize,
    exitblock: Option<BlockId>,
    exitedges: Vec<FloatingEdge>,
    immed_container: Option<usize>,
}

impl LoopBody {
    /// A loop with the given head and no tails yet.
    pub fn new(head: BlockId) -> LoopBody {
        LoopBody {
            head: Some(head),
            tails: Vec::new(),
            depth: 0,
            uniquecount: 0,
            exitblock: None,
            exitedges: Vec::new(),
            immed_container: None,
        }
    }

    /// The head block of the loop (`getHead`); `None` once the loop has been merged into another
    /// with the same head.
    pub fn head(&self) -> Option<BlockId> {
        self.head
    }

    /// The tails of the loop: the nodes with a back edge into the head.
    pub fn tails(&self) -> &[BlockId] {
        &self.tails
    }

    /// The nesting depth: the number of loops that contain this one.
    pub fn depth(&self) -> i32 {
        self.depth
    }

    /// The official exit block of the loop, or `None` (`getExitBlock`).
    pub fn exit_block(&self) -> Option<BlockId> {
        self.exitblock
    }

    /// The edges that exit to the formal exit block, in priority order for removal.
    pub fn exit_edges(&self) -> &[FloatingEdge] {
        &self.exitedges
    }

    /// The loop that most immediately contains this one (index into the collection).
    pub fn immediate_container(&self) -> Option<usize> {
        self.immed_container
    }

    /// Add a tail to the loop (`addTail`).
    pub fn add_tail(&mut self, bl: BlockId) {
        self.tails.push(bl);
    }

    /// Find blocks of the containing loop that are not in this one (`extendToContainer`).
    ///
    /// Assuming this loop has all of its nodes marked, find all additional nodes that make up the
    /// body of the `container` loop. Mark these and put them in `body`.
    fn extend_to_container(&self, arena: &mut BlockArena, container: &LoopBody, body: &mut Vec<BlockId>) {
        let mut i = 0;
        let chead = container.head.expect("container loop has a head");
        if !arena[chead].is_mark() {
            // container head may already be in subloop, if not
            arena[chead].set_mark(); // add it to new body
            body.push(chead);
            i = 1; // make sure we don't traverse back from it
        }
        for &tail in &container.tails {
            if !arena[tail].is_mark() {
                // container tail may already be in subloop, if not
                arena[tail].set_mark();
                body.push(tail); // add to body, make sure we DO traverse back from it
            }
        }
        // -this- head is already marked, but hasn't been traversed
        let head = self.head.expect("loop has a head");
        if head != chead {
            // Unless the container has the same head, traverse the contained head
            for k in 0..arena[head].size_in() {
                if arena[head].is_goto_in(k) {
                    continue; // Don't trace back through irreducible edges
                }
                let bl = arena[head].in_block(k);
                if arena[bl].is_mark() {
                    continue; // Already in list
                }
                arena[bl].set_mark();
                body.push(bl);
            }
        }
        while i < body.len() {
            let curblock = body[i];
            i += 1;
            for k in 0..arena[curblock].size_in() {
                if arena[curblock].is_goto_in(k) {
                    continue; // Don't trace back through irreducible edges
                }
                let bl = arena[curblock].in_block(k);
                if arena[bl].is_mark() {
                    continue; // Already in list
                }
                arena[bl].set_mark();
                body.push(bl);
            }
        }
    }

    /// Update the loop to the current view of the graph (`update`): the head moves up to the
    /// component of `graph` that now holds it, and so do the tails, until one is found that has
    /// not collapsed into the head. That first updated tail is returned. The loop may still exist
    /// as a head node with an out edge back into itself, in which case the head is returned as the
    /// active tail. If the loop has been completely collapsed, `None` is returned.
    pub fn update(&mut self, arena: &BlockArena, graph: BlockId) -> Option<BlockId> {
        let mut head = self.head.expect("loop has a head");
        while arena[head].parent() != Some(graph) {
            head = arena[head].parent().expect("loop head left the graph");
        }
        self.head = Some(head);
        for i in 0..self.tails.len() {
            let mut bottom = self.tails[i];
            while arena[bottom].parent() != Some(graph) {
                bottom = arena[bottom].parent().expect("loop tail left the graph");
            }
            self.tails[i] = bottom;
            if bottom != head {
                // If the loop hasn't been fully collapsed yet
                return Some(bottom);
            }
        }
        for i in (0..arena[head].size_out()).rev() {
            if arena[head].out_block(i) == head {
                // Check for head looping with itself
                return Some(head);
            }
        }
        None
    }

    /// Collect all blocks that reach a tail of the loop without going through the head, mark them
    /// and put them in `body` (`findBase`).
    pub fn find_base(&mut self, arena: &mut BlockArena, body: &mut Vec<BlockId>) {
        let head = self.head.expect("loop has a head");
        arena[head].set_mark();
        body.push(head);
        for &tail in &self.tails {
            if !arena[tail].is_mark() {
                arena[tail].set_mark();
                body.push(tail);
            }
        }
        self.uniquecount = body.len(); // Number of nodes that either head or tail
        let mut i = 1;
        while i < body.len() {
            let curblock = body[i];
            i += 1;
            for k in 0..arena[curblock].size_in() {
                if arena[curblock].is_goto_in(k) {
                    continue; // Don't trace back through irreducible edges
                }
                let bl = arena[curblock].in_block(k);
                if arena[bl].is_mark() {
                    continue; // Already in list
                }
                arena[bl].set_mark();
                body.push(bl);
            }
        }
    }

    /// Extend the `body` of the loop to every block that can be reached *only* from the head
    /// without hitting the exit block (`extend`). `body` has been filled out by
    /// [`find_base`](Self::find_base) and all its blocks are marked.
    pub fn extend(&self, arena: &mut BlockArena, body: &mut Vec<BlockId>) {
        let mut trial: Vec<BlockId> = Vec::new();
        let mut i = 0;
        while i < body.len() {
            let bl = body[i];
            i += 1;
            for j in 0..arena[bl].size_out() {
                if arena[bl].is_goto_out(j) {
                    continue; // Don't extend through goto edge
                }
                let curbl = arena[bl].out_block(j);
                if arena[curbl].is_mark() {
                    continue;
                }
                if Some(curbl) == self.exitblock {
                    continue;
                }
                let mut count = arena[curbl].visit_count();
                if count == 0 {
                    trial.push(curbl); // New possible extension
                }
                count += 1;
                arena[curbl].set_visit_count(count);
                if count as usize == arena[curbl].size_in() {
                    arena[curbl].set_mark();
                    body.push(curbl);
                }
            }
        }
        for t in trial {
            arena[t].set_visit_count(0); // Make sure to clear the count
        }
    }

    /// Choose the exit block of the loop (`findExit`). A structured loop is allowed at most one
    /// exit block. First a set of trial exits is built, preferring those from a tail, then from the
    /// head, then from the middle. If there is no containing loop the first exit found is chosen;
    /// otherwise the exit must be a block of the containing loop (`container`, the loop named by
    /// [`immediate_container`](Self::immediate_container)). The blocks of `body` must be marked.
    pub fn find_exit(&mut self, arena: &mut BlockArena, body: &[BlockId], container: Option<&LoopBody>) {
        let mut trialexit: Vec<BlockId> = Vec::new();
        for &tail in &self.tails {
            for i in 0..arena[tail].size_out() {
                if arena[tail].is_goto_out(i) {
                    continue; // Don't use goto as exit edge
                }
                let curbl = arena[tail].out_block(i);
                if !arena[curbl].is_mark() {
                    if container.is_none() {
                        self.exitblock = Some(curbl);
                        return;
                    }
                    trialexit.push(curbl);
                }
            }
        }
        for (i, &bl) in body.iter().enumerate() {
            if i > 0 && i < self.uniquecount {
                continue; // Filter out tails (processed previously)
            }
            for j in 0..arena[bl].size_out() {
                if arena[bl].is_goto_out(j) {
                    continue; // Don't use goto as exit edge
                }
                let curbl = arena[bl].out_block(j);
                if !arena[curbl].is_mark() {
                    if container.is_none() {
                        self.exitblock = Some(curbl);
                        return;
                    }
                    trialexit.push(curbl);
                }
            }
        }
        self.exitblock = None; // Default exit is null, if no block meeting condition can be found
        if trialexit.is_empty() {
            return;
        }
        // If there is a containing loop, force exitblock to be in the containing loop
        if let Some(container) = container {
            let mut extension = Vec::new();
            self.extend_to_container(arena, container, &mut extension);
            for &bl in &trialexit {
                if arena[bl].is_mark() {
                    self.exitblock = Some(bl);
                    break;
                }
            }
            Self::clear_marks(arena, &extension);
        }
    }

    /// Put the preferred tail first (`orderTails`). If there is more than one tail, some are more
    /// "preferred" than others and should have their exit edges preserved longer and be the target
    /// of the DAG path. Currently a single tail that has an out edge to the exit block is moved to
    /// the front.
    pub fn order_tails(&mut self, arena: &BlockArena) {
        if self.tails.len() <= 1 {
            return;
        }
        let Some(exitblock) = self.exitblock else { return };
        let mut prefindex = 0;
        while prefindex < self.tails.len() {
            let trial = self.tails[prefindex];
            if (0..arena[trial].size_out()).any(|j| arena[trial].out_block(j) == exitblock) {
                break;
            }
            prefindex += 1;
        }
        if prefindex >= self.tails.len() || prefindex == 0 {
            return;
        }
        self.tails.swap(0, prefindex); // Swap preferred tail into the first position
    }

    /// Label any edge that leaves the set of nodes in `body` (`labelExitEdges`). The edges are put
    /// in priority for removal: middle exits first, then head exits, then tail exits, and edges to
    /// the exit block last. All the nodes of `body` must be marked.
    pub fn label_exit_edges(&mut self, arena: &BlockArena, body: &[BlockId]) {
        let mut toexitblock: Vec<BlockId> = Vec::new();
        let exitblock = self.exitblock;
        let scan = |curblock: BlockId, exitedges: &mut Vec<FloatingEdge>, toexit: &mut Vec<BlockId>| {
            for k in 0..arena[curblock].size_out() {
                if arena[curblock].is_goto_out(k) {
                    continue; // Don't exit through goto edges
                }
                let bl = arena[curblock].out_block(k);
                if Some(bl) == exitblock {
                    toexit.push(curblock);
                    continue; // Postpone exit to exitblock
                }
                if !arena[bl].is_mark() {
                    exitedges.push(FloatingEdge::new(curblock, bl));
                }
            }
        };
        for &curblock in body.iter().skip(self.uniquecount) {
            // For non-head/tail nodes of graph
            scan(curblock, &mut self.exitedges, &mut toexitblock);
        }
        if let Some(head) = self.head {
            scan(head, &mut self.exitedges, &mut toexitblock);
        }
        for &curblock in self.tails.iter().rev() {
            // Put exits from more preferred tails later
            if Some(curblock) == self.head {
                continue;
            }
            scan(curblock, &mut self.exitedges, &mut toexitblock);
        }
        for bl in toexitblock {
            // Now we do exits to exitblock
            self.exitedges.push(FloatingEdge::new(bl, exitblock.expect("an exit to the exit block")));
        }
    }

    /// Record any loops that loop `me` of `bodies` contains (`labelContainments`): search `body`
    /// (the set of nodes making up the loop) for the heads of other loops and update their `depth`
    /// and `immed_container`. `looporder` is the list of known loops, sorted by head.
    pub fn label_containments(
        bodies: &mut [LoopBody],
        me: usize,
        arena: &BlockArena,
        body: &[BlockId],
        looporder: &[usize],
    ) {
        let head = bodies[me].head;
        let mut containlist: Vec<usize> = Vec::new();
        for &curblock in body {
            if Some(curblock) != head {
                if let Some(subloop) = Self::find(bodies, arena, curblock, looporder) {
                    containlist.push(subloop);
                    bodies[subloop].depth += 1;
                }
            }
        }
        // The following works even though the depth fields may shift during subsequent calls to
        // this routine. Once a LoopBody calls this routine the depth of any contained loop will
        // permanently be bigger than this LoopBody, because any other loop will either increment
        // the depth of both this LoopBody and any loop that it contains, or increment neither, or
        // NOT increment the LoopBody but DO increment a contained loop. So when the immediate
        // container of a loop runs this, it has a depth greater than any containing LoopBody that
        // has already run, and claims the immed_container position.
        let mydepth = bodies[me].depth;
        for lb in containlist {
            // Keep track of the most immediate container
            let better = match bodies[lb].immed_container {
                None => true,
                Some(c) => bodies[c].depth < mydepth,
            };
            if better {
                bodies[lb].immed_container = Some(me);
            }
        }
    }

    /// Add the edges that exit this loop to the list of likely `goto`s with the proper priority
    /// (`emitLikelyEdges`). The exit edges come out in (reverse) priority order, then the back
    /// edges of the tails, the official exit edge being held back until just before the final back
    /// edge.
    pub fn emit_likely_edges(&mut self, arena: &BlockArena, likely: &mut Vec<FloatingEdge>, graph: BlockId) {
        let mut head = self.head.expect("loop has a head");
        while arena[head].parent() != Some(graph) {
            head = arena[head].parent().expect("loop head left the graph");
        }
        self.head = Some(head);
        if let Some(mut ex) = self.exitblock {
            while arena[ex].parent() != Some(graph) {
                ex = arena[ex].parent().expect("loop exit left the graph");
            }
            self.exitblock = Some(ex);
        }
        for i in 0..self.tails.len() {
            let mut tail = self.tails[i];
            while arena[tail].parent() != Some(graph) {
                tail = arena[tail].parent().expect("loop tail left the graph");
            }
            self.tails[i] = tail;
            if Some(tail) == self.exitblock {
                // If the exitblock was collapsed into the tail, we no longer really have an exit
                self.exitblock = None;
            }
        }
        let mut hold: Option<(BlockId, BlockId)> = None;
        let n = self.exitedges.len();
        for idx in 0..n {
            let Some((inbl, outedge)) = self.exitedges[idx].get_current_edge(arena, graph) else {
                continue;
            };
            let outbl = arena[inbl].out_block(outedge);
            if idx + 1 == n && Some(outbl) == self.exitblock {
                // If this is the official exit edge, hold off putting the edge in list
                hold = Some((inbl, outbl));
                break;
            }
            likely.push(FloatingEdge::new(inbl, outbl));
        }
        for i in (0..self.tails.len()).rev() {
            // Go in reverse order, to put out less preferred back-edges first
            if i == 0 {
                if let Some((hi, ho)) = hold {
                    likely.push(FloatingEdge::new(hi, ho)); // Put in delayed exit, right before final backedge
                }
            }
            let tail = self.tails[i];
            for j in 0..arena[tail].size_out() {
                let bl = arena[tail].out_block(j);
                if bl == head {
                    // If out edge to head (back-edge for this loop), emit it
                    likely.push(FloatingEdge::new(tail, head));
                }
            }
        }
    }

    /// Mark all the exits of this loop with the loop-exit edge property (`setExitMarks`).
    pub fn set_exit_marks(&mut self, arena: &mut BlockArena, graph: BlockId) {
        for idx in 0..self.exitedges.len() {
            if let Some((inloop, outedge)) = self.exitedges[idx].get_current_edge(arena, graph) {
                arena.set_loop_exit(inloop, outedge);
            }
        }
    }

    /// Clear the loop-exit edge property on any edge exiting this loop (`clearExitMarks`).
    pub fn clear_exit_marks(&mut self, arena: &mut BlockArena, graph: BlockId) {
        for idx in 0..self.exitedges.len() {
            if let Some((inloop, outedge)) = self.exitedges[idx].get_current_edge(arena, graph) {
                arena.clear_loop_exit(inloop, outedge);
            }
        }
    }

    /// Look for loops of `looporder` that share a head and merge each tail from one into the other
    /// (`mergeIdenticalHeads`). `looporder` is shortened to the loops that remain; the merged-away
    /// loops have their head set to `None` for later clean up. `looporder` must be sorted by
    /// [`compare_ends`](Self::compare_ends).
    pub fn merge_identical_heads(bodies: &mut [LoopBody], looporder: &mut Vec<usize>) {
        if looporder.is_empty() {
            return;
        }
        let mut i = 0;
        let mut j = i + 1;
        let mut curbody = looporder[i];
        while j < looporder.len() {
            let nextbody = looporder[j];
            j += 1;
            if bodies[nextbody].head == bodies[curbody].head {
                let t = bodies[nextbody].tails[0];
                bodies[curbody].add_tail(t);
                bodies[nextbody].head = None; // Mark this LoopBody as subsumed
            } else {
                i += 1;
                looporder[i] = nextbody;
                curbody = nextbody;
            }
        }
        i += 1; // Total size of merged array
        looporder.truncate(i);
    }

    /// Order two loops by the index of the head and then the first tail (`compare_ends`).
    pub fn compare_ends(a: &LoopBody, b: &LoopBody, arena: &BlockArena) -> std::cmp::Ordering {
        let ai = arena[a.head.expect("loop has a head")].index();
        let bi = arena[b.head.expect("loop has a head")].index();
        ai.cmp(&bi).then_with(|| arena[a.tails[0]].index().cmp(&arena[b.tails[0]].index())) // Only the first tail
    }

    /// Compare the head of loop `a` with the block `looptop` by index (`compare_head`).
    pub fn compare_head(a: &LoopBody, looptop: BlockId, arena: &BlockArena) -> std::cmp::Ordering {
        arena[a.head.expect("loop has a head")].index().cmp(&arena[looptop].index())
    }

    /// Given the top block of a loop, find the corresponding loop among `looporder` (indexes into
    /// `bodies`, sorted by head), after [`merge_identical_heads`](Self::merge_identical_heads) made
    /// the head unique (`find`).
    pub fn find(bodies: &[LoopBody], arena: &BlockArena, looptop: BlockId, looporder: &[usize]) -> Option<usize> {
        let (mut min, mut max) = (0isize, looporder.len() as isize - 1);
        while min <= max {
            let mid = (min + max) / 2;
            match Self::compare_head(&bodies[looporder[mid as usize]], looptop, arena) {
                std::cmp::Ordering::Equal => return Some(looporder[mid as usize]),
                std::cmp::Ordering::Less => min = mid + 1,
                std::cmp::Ordering::Greater => max = mid - 1,
            }
        }
        None
    }

    /// Clear the marks of the blocks of `body` (`clearMarks`).
    pub fn clear_marks(arena: &mut BlockArena, body: &[BlockId]) {
        for &b in body {
            arena[b].clear_mark();
        }
    }
}
