//! Topological scope of variables (`cover.hh` / `cover.cc`): [`CoverPoint`], [`CoverBlock`],
//! [`Cover`] and [`PcodeOpSet`].
//!
//! # Shapes
//!
//! * The C++ `const PcodeOp *` start/stop of a `CoverBlock` doubles as a marker: `0` is the very
//!   beginning of the block, `1` the very end, `2` "the function input". That is the enum
//!   [`CoverPoint`]. `CoverPoint::Begin` is the null pointer, so a default (`Begin`, `Begin`)
//!   block is the empty block.
//! * `Cover` keeps `map<int4,CoverBlock>` as a `BTreeMap<i32, CoverBlock>` keyed by block index.
//! * Everything that needs an op or a block (`PcodeOp::getSeqNum().getOrder()`, `getParent()`,
//!   `FlowBlock::getIn`) takes a [`CoverContext`] parameter instead of dereferencing a pointer.
//! * `PcodeOpSet` is a plain struct. The C++ pure virtuals become caller responsibilities:
//!   the owner calls `add_op` + `finalize` when `!is_populated()` (the `populate` callback) and
//!   passes the `affectsTest` closure to [`Cover::intersect_op_set`].

use std::collections::BTreeMap;
use std::fmt;

use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};
use super::op_view::{CoverContext, OpView};
use super::varnode_bank::VarnodeBank;

/// One end of a [`CoverBlock`] range: a p-code op or one of the three special encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum CoverPoint {
    /// The very beginning of the block (C++ null pointer `0`). As a block's `stop` this also
    /// means "nothing covered yet".
    #[default]
    Begin,
    /// The very end of the block (C++ pointer value `1`).
    End,
    /// The function input (C++ pointer value `2`); compares as the beginning of the block.
    Input,
    /// A particular p-code op.
    Op(OpId),
}

/// The topological scope of a variable within a basic block (`CoverBlock`).
///
/// Within a basic block the scope is a contiguous range of ops from `start` to `stop` inclusive.
/// If `start` comes after `stop` in block order, the range wraps around the block (two pieces).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct CoverBlock {
    start: CoverPoint,
    stop: CoverPoint,
}

impl CoverBlock {
    /// An empty (uncovered) block (`CoverBlock()`).
    pub const fn new() -> Self {
        CoverBlock { start: CoverPoint::Begin, stop: CoverPoint::Begin }
    }

    /// The comparison index of a point within its block (`CoverBlock::getUIndex`).
    ///
    /// `MULTIEQUAL` ops count as the very beginning of the block; an `INDIRECT` counts as the
    /// op it is indirect for.
    pub fn uindex(point: CoverPoint, ctx: &impl OpView) -> u32 {
        match point {
            CoverPoint::Begin | CoverPoint::Input => 0,
            CoverPoint::End => u32::MAX,
            CoverPoint::Op(op) => {
                if ctx.is_marker(op) {
                    match ctx.code(op) {
                        OpCode::CpuiMultiequal => return 0,
                        OpCode::CpuiIndirect => return ctx.order(ctx.indirect_target(op)),
                        _ => {}
                    }
                }
                ctx.order(op)
            }
        }
    }

    /// Beginning of the range (`getStart`).
    pub const fn start(&self) -> CoverPoint {
        self.start
    }

    /// End of the range (`getStop`).
    pub const fn stop(&self) -> CoverPoint {
        self.stop
    }

    /// Clear to empty/uncovered (`clear`).
    pub fn clear(&mut self) {
        *self = CoverBlock::new();
    }

    /// Mark the whole block as covered (`setAll`).
    pub fn set_all(&mut self) {
        self.start = CoverPoint::Begin;
        self.stop = CoverPoint::End;
    }

    /// Reset the start of the range (`setBegin`); an empty stop becomes the end of the block.
    pub fn set_begin(&mut self, begin: CoverPoint) {
        self.start = begin;
        if self.stop == CoverPoint::Begin {
            self.stop = CoverPoint::End;
        }
    }

    /// Reset the end of the range (`setEnd`).
    pub fn set_end(&mut self, end: CoverPoint) {
        self.stop = end;
    }

    /// Is this empty/uncovered (`empty`)?
    pub fn is_empty(&self) -> bool {
        self.start == CoverPoint::Begin && self.stop == CoverPoint::Begin
    }

    /// Characterize the intersection with another block (`intersect`): 0 for none, 1 if only at
    /// boundary points, 2 if a whole interval intersects.
    pub fn intersect(&self, op2: &CoverBlock, ctx: &impl OpView) -> i32 {
        if self.is_empty() || op2.is_empty() {
            return 0;
        }
        let ustart = Self::uindex(self.start, ctx);
        let ustop = Self::uindex(self.stop, ctx);
        let u2start = Self::uindex(op2.start, ctx);
        let u2stop = Self::uindex(op2.stop, ctx);
        if ustart <= ustop {
            if u2start <= u2stop {
                // We are both one piece
                if ustop <= u2start || u2stop <= ustart {
                    return if ustart == u2stop || ustop == u2start { 1 } else { 0 };
                }
            } else if ustart >= u2stop && ustop <= u2start {
                // They are two-piece, we are one-piece
                return if ustart == u2stop || ustop == u2start { 1 } else { 0 };
            }
        } else if u2start <= u2stop && u2start >= ustop && u2stop <= ustart {
            // They are one piece, we are two-piece. If both are two-pieces the intersection
            // must be an interval.
            return if u2start == ustop || u2stop == ustart { 1 } else { 0 };
        }
        2
    }

    /// Is the point inside the range (`contain`)?
    pub fn contain(&self, point: CoverPoint, ctx: &impl OpView) -> bool {
        if self.is_empty() {
            return false;
        }
        let upoint = Self::uindex(point, ctx);
        let ustart = Self::uindex(self.start, ctx);
        let ustop = Self::uindex(self.stop, ctx);
        if ustart <= ustop {
            upoint >= ustart && upoint <= ustop
        } else {
            upoint <= ustop || upoint >= ustart
        }
    }

    /// Characterize the point as a boundary (`boundary`): 0 if not on the boundary, 1 if on the
    /// tail, 2 if on the defining point.
    pub fn boundary(&self, point: CoverPoint, ctx: &impl OpView) -> i32 {
        if self.is_empty() {
            return 0;
        }
        let val = Self::uindex(point, ctx);
        if Self::uindex(self.start, ctx) == val && self.start != CoverPoint::Begin {
            return 2;
        }
        if Self::uindex(self.stop, ctx) == val {
            return 1;
        }
        0
    }

    /// Replace this with the union of this and `op2` (`merge`).
    pub fn merge(&mut self, op2: &CoverBlock, ctx: &impl OpView) {
        if op2.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = *op2;
            return;
        }
        let ustart = Self::uindex(self.start, ctx);
        let u2start = Self::uindex(op2.start, ctx);
        // Is start contained in op2
        let internal4 = ustart == 0 && op2.stop == CoverPoint::End;
        let internal1 = internal4 || op2.contain(self.start, ctx);
        // Is op2.start contained in this
        let internal3 = u2start == 0 && self.stop == CoverPoint::End;
        let internal2 = internal3 || self.contain(op2.start, ctx);

        if internal1 && internal2 && (ustart != u2start || internal3 || internal4) {
            // Covered entire block
            self.set_all();
            return;
        }
        if internal1 {
            self.start = op2.start; // Pick non-internal start
        } else if !internal2 {
            // Disjoint intervals
            if ustart < u2start {
                self.stop = op2.stop; // Pick earliest start, then take other stop
            } else {
                self.start = op2.start;
            }
            return;
        }
        if internal3 || op2.contain(self.stop, ctx) {
            self.stop = op2.stop; // Pick non-internal stop
        }
    }

    /// Describe the covered range of ops (`print`).
    pub fn print(
        &self,
        ctx: &impl OpView,
        mgr: &AddrSpaceManager,
        w: &mut dyn fmt::Write,
    ) -> fmt::Result {
        if self.is_empty() {
            return w.write_str("empty");
        }
        let ustart = Self::uindex(self.start, ctx);
        let ustop = Self::uindex(self.stop, ctx);
        match (ustart, self.start) {
            (0, _) => w.write_str("begin")?,
            (u32::MAX, _) => w.write_str("end")?,
            (_, CoverPoint::Op(op)) => ctx.seq_num(op).print(mgr, w)?,
            _ => {}
        }
        w.write_char('-')?;
        match (ustop, self.stop) {
            (0, _) => w.write_str("begin"),
            (u32::MAX, _) => w.write_str("end"),
            (_, CoverPoint::Op(op)) => ctx.seq_num(op).print(mgr, w),
            _ => Ok(()),
        }
    }
}

/// A set of ops that can be tested for [`Cover`] intersections (`PcodeOpSet`).
///
/// The owner fills it lazily: when [`PcodeOpSet::is_populated`] is false it calls
/// [`add_op`](Self::add_op) for each op and then [`finalize`](Self::finalize). Once an
/// intersection is found, the owner's `affectsTest` decides whether merging is prevented.
#[derive(Clone, Debug, Default)]
pub struct PcodeOpSet {
    op_list: Vec<OpId>,
    block_start: Vec<usize>,
    is_pop: bool,
}

impl PcodeOpSet {
    /// An empty, unpopulated set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Has the set been finalized since the last `clear`?
    pub fn is_populated(&self) -> bool {
        self.is_pop
    }

    /// Add an op to the set.
    pub fn add_op(&mut self, op: OpId) {
        self.op_list.push(op);
    }

    /// Sort the ops by block index then `SeqNum::order` and index the first op of each block
    /// (`finalize`).
    pub fn finalize(&mut self, ctx: &impl OpView) {
        self.op_list.sort_by(|&a, &b| Self::compare_by_block(a, b, ctx));
        let mut block_num = -1;
        self.block_start.clear();
        for (i, &op) in self.op_list.iter().enumerate() {
            let new_block_num = ctx.parent_index(op);
            if new_block_num > block_num {
                self.block_start.push(i);
                block_num = new_block_num;
            }
        }
        self.is_pop = true;
    }

    /// Drop all ops and mark the set unpopulated (`clear`).
    pub fn clear(&mut self) {
        self.is_pop = false;
        self.op_list.clear();
        self.block_start.clear();
    }

    /// The ops, sorted by block then order once finalized.
    pub fn ops(&self) -> &[OpId] {
        &self.op_list
    }

    /// Order ops first by containing block index, then by `SeqNum::order` (`compareByBlock`).
    pub fn compare_by_block(a: OpId, b: OpId, ctx: &impl OpView) -> std::cmp::Ordering {
        ctx.parent_index(a)
            .cmp(&ctx.parent_index(b))
            .then_with(|| ctx.order(a).cmp(&ctx.order(b)))
    }
}

/// The topological scope of a single variable: a map from block index to its non-empty
/// [`CoverBlock`] (`Cover`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cover {
    cover: BTreeMap<i32, CoverBlock>,
}

impl Cover {
    /// An empty cover.
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear to an empty cover (`clear`).
    pub fn clear(&mut self) {
        self.cover.clear();
    }

    /// The (block index, range) pairs in ascending block order (`begin`/`end`).
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (i32, &CoverBlock)> + '_ {
        self.cover.iter().map(|(&i, b)| (i, b))
    }

    /// Order this cover against another by the index of the first partly covered block
    /// (`compareTo`); an empty cover sorts last.
    pub fn compare_to(&self, op2: &Cover) -> i32 {
        let a = self.cover.keys().next().copied().unwrap_or(1_000_000);
        let b = op2.cover.keys().next().copied().unwrap_or(1_000_000);
        match a.cmp(&b) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        }
    }

    /// How much of block `i` is covered (`getCoverBlock`); empty if the block is absent.
    pub fn cover_block(&self, i: i32) -> CoverBlock {
        self.cover.get(&i).copied().unwrap_or_default()
    }

    /// Characterize the intersection with another cover (`intersect`): 0 for none, 1 if only on
    /// a boundary point, 2 if a range of ops is shared.
    pub fn intersect(&self, op2: &Cover, ctx: &impl OpView) -> i32 {
        let mut res = 0;
        let mut it = self.cover.iter().peekable();
        let mut it2 = op2.cover.iter().peekable();
        while let (Some(&(&k, b)), Some(&(&k2, b2))) = (it.peek(), it2.peek()) {
            if k < k2 {
                it.next();
            } else if k > k2 {
                it2.next();
            } else {
                match b.intersect(b2, ctx) {
                    2 => return 2,
                    1 => res = 1,
                    _ => {}
                }
                it.next();
                it2.next();
            }
        }
        res
    }

    /// List the blocks where the intersection characterization is at least `level`
    /// (`intersectList`).
    pub fn intersect_list(&self, op2: &Cover, level: i32, ctx: &impl OpView) -> Vec<i32> {
        let mut out = Vec::new();
        let mut it = self.cover.iter().peekable();
        let mut it2 = op2.cover.iter().peekable();
        while let (Some(&(&k, b)), Some(&(&k2, b2))) = (it.peek(), it2.peek()) {
            if k < k2 {
                it.next();
            } else if k > k2 {
                it2.next();
            } else {
                if b.intersect(b2, ctx) >= level {
                    out.push(k);
                }
                it.next();
                it2.next();
            }
        }
        out
    }

    /// Does this cover contain any op of `op_set` for which `affects_test(op, rep)` holds
    /// (`intersect(PcodeOpSet, Varnode *)`)? The set must be populated.
    ///
    /// The traversal is the C++ one verbatim, including the point where it advances
    /// `setBlock` without refreshing `setIndex` after a matched block; nothing here "fixes" it.
    pub fn intersect_op_set(
        &self,
        op_set: &PcodeOpSet,
        rep: VarnodeId,
        ctx: &impl OpView,
        mut affects_test: impl FnMut(OpId, VarnodeId) -> bool,
    ) -> bool {
        if op_set.op_list.is_empty() {
            return false;
        }
        let mut set_block = 0usize;
        let mut op_index = op_set.block_start[set_block];
        let mut set_index = ctx.parent_index(op_set.op_list[op_index]);
        let mut cover_iter = self.cover.range(ctx.parent_index(op_set.op_list[0])..);
        let mut cur = cover_iter.next();
        while let Some((&cover_index, &cover_block)) = cur {
            if cover_index < set_index {
                cur = cover_iter.next();
            } else if cover_index > set_index {
                set_block += 1;
                if set_block >= op_set.block_start.len() {
                    break;
                }
                op_index = op_set.block_start[set_block];
                set_index = ctx.parent_index(op_set.op_list[op_index]);
            } else {
                cur = cover_iter.next();
                let mut op_max = op_set.op_list.len();
                set_block += 1;
                if set_block < op_set.block_start.len() {
                    op_max = op_set.block_start[set_block];
                }
                loop {
                    let op = op_set.op_list[op_index];
                    let pt = CoverPoint::Op(op);
                    if cover_block.contain(pt, ctx)
                        && cover_block.boundary(pt, ctx) == 0
                        && affects_test(op, rep)
                    {
                        return true;
                    }
                    op_index += 1;
                    if op_index >= op_max {
                        break;
                    }
                }
                if set_block >= op_set.block_start.len() {
                    break;
                }
            }
        }
        false
    }

    /// Characterize the intersection looking only at block `blk` (`intersectByBlock`).
    pub fn intersect_by_block(&self, blk: i32, op2: &Cover, ctx: &impl OpView) -> i32 {
        match (self.cover.get(&blk), op2.cover.get(&blk)) {
            (Some(a), Some(b)) => a.intersect(b, ctx),
            _ => 0,
        }
    }

    /// Does this cover contain `op` (`contain`)? `max` is 1 to test for any containment, 2 to
    /// force interior containment.
    pub fn contain(&self, op: OpId, max: i32, ctx: &impl OpView) -> bool {
        let Some(block) = self.cover.get(&ctx.parent_index(op)) else {
            return false;
        };
        let pt = CoverPoint::Op(op);
        if block.contain(pt, ctx) {
            if max == 1 {
                return true;
            }
            if block.boundary(pt, ctx) == 0 {
                return true;
            }
        }
        false
    }

    /// Check the definition of `vn` for containment (`containVarnodeDef`): 0 if the cover does
    /// not contain it, 1 for the interior, 2 if the defining points intersect, 3 if the cover's
    /// tail is the definition.
    pub fn contain_varnode_def(&self, vn: VarnodeId, bank: &VarnodeBank, ctx: &impl OpView) -> i32 {
        let (pt, blk) = match bank[vn].def() {
            Some(op) => (CoverPoint::Op(op), ctx.parent_index(op)),
            None => (CoverPoint::Input, 0),
        };
        let Some(block) = self.cover.get(&blk) else {
            return 0;
        };
        if block.contain(pt, ctx) {
            return match block.boundary(pt, ctx) {
                0 => 1,
                2 => 2,
                _ => 3,
            };
        }
        0
    }

    /// Merge another cover into this one block by block (`merge`).
    pub fn merge(&mut self, op2: &Cover, ctx: &impl OpView) {
        for (&i, b) in &op2.cover {
            self.cover.entry(i).or_default().merge(b, ctx);
        }
    }

    /// Reset to all the ops between where `vn` is defined and every place it is read
    /// (`rebuild`). Implied outputs of the readers extend the walk.
    pub fn rebuild(&mut self, vn: VarnodeId, bank: &VarnodeBank, ctx: &impl CoverContext) {
        let mut path = vec![vn];
        let mut pos = 0;
        self.add_def_point(vn, bank, ctx);
        loop {
            let cur = path[pos];
            pos += 1;
            for &op in bank[cur].descend() {
                self.add_ref_point(op, vn, ctx);
                if let Some(out) = ctx.output(op) {
                    if bank[out].is_implied() {
                        path.push(out);
                    }
                }
            }
            if pos >= path.len() {
                break;
            }
        }
    }

    /// Reset to the single point where `vn` is defined (`addDefPoint`); an input is covered at
    /// the start of block 0.
    pub fn add_def_point(&mut self, vn: VarnodeId, bank: &VarnodeBank, ctx: &impl OpView) {
        self.cover.clear();
        let v = &bank[vn];
        if let Some(def) = v.def() {
            let block = self.cover.entry(ctx.parent_index(def)).or_default();
            block.set_begin(CoverPoint::Op(def));
            block.set_end(CoverPoint::Op(def));
        } else if v.is_input() {
            let block = self.cover.entry(0).or_default();
            block.set_begin(CoverPoint::Input);
            block.set_end(CoverPoint::Input);
        }
    }

    /// Fill in recursively from the bottom of block `bl` backward until existing cover is hit
    /// (`addRefRecurse`).
    fn add_ref_recurse(&mut self, bl: i32, ctx: &impl CoverContext) {
        let block = self.cover.entry(bl).or_default();
        if block.is_empty() {
            block.set_all(); // No cover encountered, fill in entire block
            for j in 0..ctx.num_in(bl) {
                self.add_ref_recurse(ctx.in_index(bl, j), ctx);
            }
        } else {
            let op = block.stop;
            let ustart = CoverBlock::uindex(block.start, ctx);
            let ustop = CoverBlock::uindex(op, ctx);
            if ustop != u32::MAX && ustop >= ustart {
                block.set_end(CoverPoint::End); // Fill in to the bottom
            }
            if ustop == 0 && block.start == CoverPoint::Begin {
                if let CoverPoint::Op(o) = op {
                    if ctx.code(o) == OpCode::CpuiMultiequal {
                        // This block contains only an infinitesimal tip of cover through one
                        // branch of a MULTIEQUAL; we still need to traverse through branches
                        for j in 0..ctx.num_in(bl) {
                            self.add_ref_recurse(ctx.in_index(bl, j), ctx);
                        }
                    }
                }
            }
        }
    }

    /// Add the read of `vn` by `reference` to this cover, filling backward until existing cover
    /// is hit (`addRefPoint`).
    pub fn add_ref_point(&mut self, reference: OpId, vn: VarnodeId, ctx: &impl CoverContext) {
        let bl = ctx.parent_index(reference);
        let block = self.cover.entry(bl).or_default();
        let rpt = CoverPoint::Op(reference);
        if block.is_empty() {
            block.set_end(rpt);
        } else if block.contain(rpt, ctx) {
            if ctx.code(reference) != OpCode::CpuiMultiequal {
                return;
            }
            // Even if a MULTIEQUAL ref is contained we may be adding new cover because we are
            // looking at a different branch, so don't return.
        } else {
            let op = block.stop;
            let startop = block.start;
            block.set_end(rpt);
            let ustop = CoverBlock::uindex(block.stop, ctx);
            if ustop >= CoverBlock::uindex(startop, ctx) {
                if let CoverPoint::Op(o) = op {
                    if ctx.code(o) == OpCode::CpuiMultiequal && startop == CoverPoint::Begin {
                        // Only an infinitesimal tip of cover through one branch of a
                        // MULTIEQUAL: still traverse through the branches.
                        for j in 0..ctx.num_in(bl) {
                            self.add_ref_recurse(ctx.in_index(bl, j), ctx);
                        }
                    }
                }
                return;
            }
        }
        if ctx.code(reference) == OpCode::CpuiMultiequal {
            for j in 0..ctx.num_input(reference) {
                if ctx.input(reference, j) == Some(vn) {
                    self.add_ref_recurse(ctx.in_index(bl, j), ctx);
                }
            }
        } else {
            for j in 0..ctx.num_in(bl) {
                self.add_ref_recurse(ctx.in_index(bl, j), ctx);
            }
        }
    }

    /// Describe this cover, one `index: range` line per block (`print`).
    pub fn print(
        &self,
        ctx: &impl OpView,
        mgr: &AddrSpaceManager,
        w: &mut dyn fmt::Write,
    ) -> fmt::Result {
        for (&i, b) in &self.cover {
            write!(w, "{}: ", i)?;
            b.print(ctx, mgr, w)?;
            writeln!(w)?;
        }
        Ok(())
    }
}
