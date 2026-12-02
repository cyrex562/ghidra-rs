//! Merging low-level varnodes into high-level variables (`merge.hh`, `merge.cc`).
//!
//! As a node in single static assignment (SSA) form, a varnode has at most one defining op. To
//! get a suitable notion of a single variable that may be reassigned at several places in a
//! function (a [`HighVariable`](crate::decompiler::core::ir::high_variable::HighVariable)),
//! individual varnodes can be *merged* into one. Varnodes may be merged if there is no pairwise
//! intersection between the covers (the ranges of code where each holds its value) of the
//! varnodes.
//!
//! For a given function, [`Merge`] attempts to merge varnodes using several strategies and keeps
//! track of cover intersections to make that cheap. The strategies fall in two categories:
//!
//! * *Forced merges* must happen, and extra varnodes (`COPY`s into new temporaries) may be added
//!   to split up problematic covers: the inputs and output of `MULTIEQUAL` and `INDIRECT` ops
//!   ([`Merge::merge_marker`]), varnodes at global storage, and varnodes at mapped stack locations
//!   ([`Merge::merge_addr_tied`]).
//! * *Speculative merges* are attempted to reduce the number of variables, and abandoned on any
//!   cover intersection; the data-flow is not changed: the input and output of one op
//!   ([`Merge::merge_adjacent`]), varnodes of the same data-type ([`Merge::merge_by_datatype`]),
//!   the input and output of every `COPY` ([`Merge::merge_opcode`]).
//!
//! `Funcdata` owns a `Merge`; see the forwarders in `funcdata/merge.rs` and the DM section of
//! `docs/decompiler-shapes.md`.

/// Split borrows of a function for cover computations: the variables, the varnode bank (mutable,
/// covers are rebuilt in it) and a view of the ops with the block graph (shared). The three are
/// disjoint fields of the function, which the borrow checker only sees through field paths.
macro_rules! parts {
    ($fd:expr) => {{
        let bblocks = $fd.graph.bblocks();
        let graph = &mut $fd.graph;
        let ir = &mut graph.ir;
        (
            &mut $fd.highs,
            &mut ir.vbank,
            $crate::decompiler::core::ir::OpBlocks {
                ops: &ir.obank,
                blocks: $crate::decompiler::core::ir::GraphView::new(&graph.blocks, bblocks),
            },
        )
    }};
}

mod block_varnode;
mod copies;
mod intersect;
mod predicates;
mod trim;

use std::cmp::Ordering;
use std::sync::OnceLock;

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::varnode_graph::{copy_shadow, partial_copy_shadow};
use crate::decompiler::core::ir::{varnode_flags as vf, Cover, HighId, LocPos, OpId, VarnodeBank, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::typeop::TypeOpTable;
use crate::decompiler::opcodes::op_code::OpCode;

pub use block_varnode::BlockVarnode;
pub use intersect::{HighIntersectTest, StackAffectingOps};
pub use predicates::{
    merge_test_adjacent, merge_test_basic, merge_test_must, merge_test_required, merge_test_speculative,
};

use predicates::high_env;

/// The cover of a varnode as last computed (`Varnode::getCover` after `updateCover`). A varnode
/// that cannot have a cover reads as an empty one.
pub(crate) fn cover_of(vbank: &VarnodeBank, vn: VarnodeId) -> &Cover {
    static EMPTY: OnceLock<Cover> = OnceLock::new();
    vbank[vn].cover_raw().unwrap_or_else(|| EMPTY.get_or_init(Cover::new))
}

/// Class for merging low-level varnodes into high-level variables (`Merge`).
///
/// The state is the cache of intersection tests and the `COPY`s inserted to trim covers. The
/// function and its environment are the parameters of every operation.
#[derive(Debug, Default)]
pub struct Merge {
    /// Cached intersection tests and the ops that affect stack variables (`testCache`,
    /// `stackAffectingOps`).
    test_cache: HighIntersectTest,
    /// `COPY` ops inserted to facilitate merges (`copyTrims`).
    copy_trims: Vec<OpId>,
}

impl Merge {
    /// A merge object with nothing cached.
    pub fn new() -> Merge {
        Merge::default()
    }

    /// Clear any cached data from the last merge process (`clear`): the intersection tests, the
    /// trims and the set of stack-affecting ops. (The registered roots of unmapped `CONCAT`
    /// trees belong to the function, which clears them with this.)
    pub fn clear(&mut self) {
        self.test_cache.clear_all();
        self.copy_trims.clear();
    }

    /// The cache of intersection tests.
    pub fn test_cache(&self) -> &HighIntersectTest {
        &self.test_cache
    }

    /// The `COPY` ops inserted to trim covers that [`process_copy_trims`](Self::process_copy_trims)
    /// has not seen yet.
    pub fn copy_trims(&self) -> &[OpId] {
        &self.copy_trims
    }

    /// Perform the low-level details of merging two variables if possible (`merge`).
    ///
    /// This only fails (returns `false`) if there is a cover intersection between the two
    /// variables. Otherwise all the members of the second are merged into the first and its cover
    /// is updated. The cached intersection tests follow the merge. The second variable is freed,
    /// unless the two were in groups and its piece did not match one of the first group's.
    ///
    /// # Errors
    /// See [`HighBank::merge`](crate::decompiler::core::ir::high_variable::HighBank::merge).
    pub fn merge(
        &mut self,
        fd: &mut Funcdata,
        env: &FuncEnv<'_, '_>,
        high1: HighId,
        high2: HighId,
        isspeculative: bool,
    ) -> CoreResult<bool> {
        if high1 == high2 {
            return Ok(true); // Already merged
        }
        if self.test_cache.intersection(fd, env, high1, high2)? {
            return Ok(false);
        }
        let cache = &mut self.test_cache;
        let (highs, vbank, ctx) = parts!(fd);
        highs.merge(high1, high2, vbank, &ctx, isspeculative, |a, b| cache.move_intersect_tests(a, b))?; // Do the actual merge
        highs.update_cover(high1, vbank, &ctx); // Update cover now so that update_high won't purge cached tests
        Ok(true)
    }

    /// Test for intersections between a variable and a list of others (`mergeTest`).
    ///
    /// If there is any cover intersection between `high` and one in `tmplist`, returns `false`.
    /// Otherwise `high` is added to the end of the list and `true` is returned. A variable with
    /// no cover (a constant) does not pass.
    ///
    /// # Errors
    /// See [`HighIntersectTest::intersection`].
    pub fn merge_test(
        &mut self,
        fd: &mut Funcdata,
        env: &FuncEnv<'_, '_>,
        high: HighId,
        tmplist: &mut Vec<HighId>,
    ) -> CoreResult<bool> {
        if !fd.highs.has_cover(high, &fd.graph.ir.vbank) {
            return Ok(false);
        }
        for &a in tmplist.iter() {
            if self.test_cache.intersection(fd, env, a, high)? {
                return Ok(false);
            }
        }
        tmplist.push(high);
        Ok(true)
    }

    /// Mark a varnode as *implied* (`markImplied`).
    ///
    /// The covers of the immediate varnodes of the expression are marked dirty. This assumes the
    /// covers of the whole expression are ultimately marked, because all its internal varnodes
    /// are passed to this method.
    pub fn mark_implied(fd: &mut Funcdata, vn: VarnodeId) {
        let (highs, vbank, _) = parts!(fd);
        highs.set_varnode_flags(vbank, vn, vf::IMPLIED); // Mark as implied
        let Some(op) = vbank[vn].def() else { return };
        let inputs: Vec<VarnodeId> = fd.graph.ir.obank[op].inputs().iter().flatten().copied().collect();
        let (highs, vbank, _) = parts!(fd);
        for defvn in inputs {
            if !vbank[defvn].has_cover() {
                continue;
            }
            highs.set_varnode_flags(vbank, defvn, vf::COVERDIRTY);
        }
    }

    /// Can the cover of `a` be inflated to include the cover of `high` without an intersection
    /// (`inflateTest`)? This tests whether an expression involving `high` can be propagated to
    /// all the read sites of the output varnode `a` of the expression: only the cover of `high`
    /// that contributes to the inflation is checked. Returns `true` if inflating **causes** an
    /// intersection.
    ///
    /// # Errors
    /// A variable has no member.
    pub fn inflate_test(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>, a: VarnodeId, high: HighId) -> CoreResult<bool> {
        let ahigh = fd.require_high(a)?;
        self.test_cache.update_high(fd, high);
        let (highs, vbank, ctx) = parts!(fd);
        for h in highs.group_highs(ahigh) {
            for &vn in highs[h].instances() {
                vbank.update_cover(vn, &ctx);
            }
        }
        let high_cover = highs.internal_cover(high).clone(); // Only check for intersections with cover contributing to inflate
        for &b in highs[ahigh].instances() {
            if copy_shadow(vbank, &ctx, b, a) {
                continue; // Intersection with a or shadows of a is allowed
            }
            if 2 == cover_of(vbank, b).intersect(&high_cover, &ctx) {
                return Ok(true);
            }
        }
        if let Some(piece) = highs[ahigh].piece() {
            highs.update_intersections(piece);
            let base_off = highs.piece(piece).offset();
            let others: Vec<_> = highs.piece(piece).intersections().to_vec();
            for q in others {
                let (other_high, other_off) = {
                    let p = highs.piece(q);
                    (p.high(), p.offset())
                };
                let off = other_off - base_off;
                for &b in highs[other_high].instances() {
                    vbank.update_cover(b, &ctx);
                    if partial_copy_shadow(vbank, &ctx, b, a, off, env.arch.spaces()) {
                        continue; // Intersection with partial shadow of a is allowed
                    }
                    if 2 == cover_of(vbank, b).intersect(&high_cover, &ctx) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// `compareHighByBlock`: is `a` ordered before `b`? The order is by the first block of the
    /// cover, then the address of the first instance, the address of its defining op, and its
    /// storage address.
    fn high_less(fd: &Funcdata, a: HighId, b: HighId) -> bool {
        let result = fd.highs.cover(a).compare_to(fd.highs.cover(b));
        if result != 0 {
            return result < 0;
        }
        let vbank = &fd.graph.ir.vbank;
        let (v1, v2) = (fd.highs[a].instances()[0], fd.highs[b].instances()[0]);
        if vbank[v1].addr() == vbank[v2].addr() {
            return match (vbank[v1].def(), vbank[v2].def()) {
                (None, def2) => def2.is_some(),
                (Some(_), None) => false,
                (Some(d1), Some(d2)) => fd.graph.ir.obank[d1].addr() < fd.graph.ir.obank[d2].addr(),
            };
        }
        vbank[v1].addr() < vbank[v2].addr()
    }

    /// Speculatively merge all variables in the list as well as possible (`mergeLinear`).
    ///
    /// The variables are first sorted by the index of the earliest block in their range. Then,
    /// proceeding in order, an attempt is made to merge each with the first of those kept. The
    /// attempt fails if the speculative test does not pass or if there are cover intersections,
    /// in which case that merge is skipped.
    fn merge_linear(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>, mut highvec: Vec<HighId>) -> CoreResult<()> {
        if highvec.len() <= 1 {
            return Ok(());
        }
        for &h in &highvec {
            self.test_cache.update_high(fd, h);
        }
        highvec.sort_by(|&a, &b| {
            if Self::high_less(fd, a, b) {
                Ordering::Less
            } else if Self::high_less(fd, b, a) {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        });
        let mut highstack: Vec<HighId> = Vec::new();
        for high in highvec {
            let mut merged = false;
            for i in 0..highstack.len() {
                let out = highstack[i];
                if merge_test_speculative(fd, env, out, high)? && self.merge(fd, env, out, high, true)? {
                    merged = true;
                    break;
                }
            }
            if !merged {
                highstack.push(high);
            }
        }
        Ok(())
    }

    /// Force the merge of a range of varnodes with the same size and storage address
    /// (`mergeRangeMust`). Any cover intersection is assumed to be snipped already, so any
    /// problem with merging is an error.
    fn merge_range_must(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>, vns: &[VarnodeId]) -> CoreResult<()> {
        let Some((&first, rest)) = vns.split_first() else { return Ok(()) };
        merge_test_must(fd, first)?;
        let high = fd.require_high(first)?;
        for &vn in rest {
            let other = fd.require_high(vn)?;
            if other == high {
                continue;
            }
            merge_test_must(fd, vn)?;
            if !self.merge(fd, env, high, other, false)? {
                return Err(CoreError::low("Forced merge caused intersection"));
            }
        }
        Ok(())
    }

    /// Try to force merges of input to output for all ops of one op-code (`mergeOpcode`).
    ///
    /// Runs through all the ops of the function in block/address order and tries to merge each
    /// input variable with the output variable; a merge that would introduce a cover intersection
    /// is skipped. This is generally used to merge the input and output of `COPY` ops if possible.
    ///
    /// # Errors
    /// A varnode has no variable.
    pub fn merge_opcode(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>, opc: OpCode) -> CoreResult<()> {
        let nblocks = fd.graph.blocks.graph_size(fd.graph.bblocks());
        for i in 0..nblocks {
            // Do merges in linear block order
            let bl = fd.graph.basic_block(i);
            let ops: Vec<OpId> = fd.graph.blocks.iter_ops(bl, &fd.graph.ir.obank).collect();
            for op in ops {
                if fd.graph.ir.obank[op].code() != opc {
                    continue;
                }
                let vn1 = fd.graph.ir.obank[op].output();
                if !merge_test_basic(fd, vn1) {
                    continue;
                }
                let Some(vn1) = vn1 else { continue };
                for j in 0..fd.graph.ir.obank[op].num_input() {
                    let vn2 = fd.graph.ir.obank[op].input(j);
                    if !merge_test_basic(fd, vn2) {
                        continue;
                    }
                    let Some(vn2) = vn2 else { continue };
                    let (h1, h2) = (fd.require_high(vn1)?, fd.require_high(vn2)?);
                    if merge_test_required(fd, env, h1, h2)? {
                        self.merge(fd, env, h1, h2, false)?; // This is a required merge
                    }
                }
            }
        }
        Ok(())
    }

    /// Try to merge all variables that have the same data-type, over every varnode of the
    /// function (`mergeByDatatype` with the whole location index as the range).
    ///
    /// # Errors
    /// A varnode has no variable.
    pub fn merge_by_datatype_all(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>) -> CoreResult<()> {
        let vns: Vec<VarnodeId> = fd.graph.ir.vbank.iter_loc().collect();
        self.merge_by_datatype(fd, env, &vns)
    }

    /// As [`merge_by_datatype`](Self::merge_by_datatype), over the varnodes of the location
    /// index from position `from` up to, but not including, `to`.
    ///
    /// # Errors
    /// A varnode has no variable.
    pub fn merge_by_datatype_range(
        &mut self,
        fd: &mut Funcdata,
        env: &FuncEnv<'_, '_>,
        from: LocPos,
        to: LocPos,
    ) -> CoreResult<()> {
        let vns: Vec<VarnodeId> = fd.graph.ir.vbank.loc_iter(from, to).collect();
        self.merge_by_datatype(fd, env, &vns)
    }

    /// Try to merge all the variables that have a member among `vns` and the same data-type
    /// (`mergeByDatatype`).
    ///
    /// The variables are sorted into groups by data-type, and an attempt is made to merge
    /// all the variables of a group. A merge that causes a cover intersection is skipped.
    ///
    /// # Errors
    /// A varnode has no variable.
    pub fn merge_by_datatype(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>, vns: &[VarnodeId]) -> CoreResult<()> {
        let mut highlist: Vec<HighId> = Vec::new();
        for &vn in vns {
            // Gather all the highs
            if fd.graph.ir.vbank[vn].is_free() {
                continue;
            }
            let high = fd.require_high(vn)?;
            if fd.highs[high].is_mark() {
                continue; // dedup
            }
            if !merge_test_basic(fd, Some(vn)) {
                continue;
            }
            if let Some(h) = fd.highs.get_mut(high) {
                h.set_mark();
            }
            highlist.push(high);
        }
        for &h in &highlist {
            if let Some(h) = fd.highs.get_mut(h) {
                h.clear_mark();
            }
        }
        let henv = high_env(env);
        while !highlist.is_empty() {
            let first = highlist.remove(0);
            let ct = fd.highs.get_type(first, &fd.graph.ir.vbank, henv)?;
            let mut highvec = vec![first];
            let mut rest = Vec::with_capacity(highlist.len());
            for high in highlist {
                if ct == fd.highs.get_type(high, &fd.graph.ir.vbank, henv)? {
                    // Check for exact same type
                    highvec.push(high);
                } else {
                    rest.push(high);
                }
            }
            highlist = rest;
            self.merge_linear(fd, env, highvec)?; // Try to merge all highs of the same type
        }
        Ok(())
    }

    /// Unify the variables of the ops of a function: speculatively merge the varnodes that are
    /// input and output to the same op (`mergeAdjacent`).
    ///
    /// If a single op has an input and an output variable with the same data-type, a merge is
    /// attempted. Each merge is speculative and skipped if it would introduce cover
    /// intersections. `ops` are the op-code descriptions that give the minimal local data-types.
    ///
    /// # Errors
    /// A varnode has no variable, or an op-code has no description.
    pub fn merge_adjacent(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, ops: &TypeOpTable) -> CoreResult<()> {
        let alive: Vec<OpId> = fd.ops_alive().collect();
        for op in alive {
            if fd.graph.ir.obank[op].is_call() {
                continue;
            }
            let vn1 = fd.graph.ir.obank[op].output();
            if !merge_test_basic(fd, vn1) {
                continue;
            }
            let Some(vn1) = vn1 else { continue };
            let high_out = fd.require_high(vn1)?;
            let ct = ops.output_type_local(&mut fd.op_context(env), op)?;
            for i in 0..fd.graph.ir.obank[op].num_input() {
                if ct != ops.input_type_local(&mut fd.op_context(env), op, i)? {
                    continue; // Only merge if types should be the same
                }
                let vn2 = fd.graph.ir.obank[op].input(i);
                if !merge_test_basic(fd, vn2) {
                    continue;
                }
                let Some(vn2) = vn2 else { continue };
                if fd.graph.ir.vbank[vn1].size() != fd.graph.ir.vbank[vn2].size() {
                    continue;
                }
                if fd.graph.ir.vbank[vn2].def().is_none() && !fd.graph.ir.vbank[vn2].is_input() {
                    continue;
                }
                let high_in = fd.require_high(vn2)?;
                let view = env.view();
                if !merge_test_adjacent(fd, &view, high_out, high_in)? {
                    continue;
                }
                if !self.test_cache.intersection(fd, &view, high_in, high_out)? {
                    // If no interval intersection
                    self.merge(fd, &view, high_out, high_in, true)?;
                }
            }
        }
        Ok(())
    }

    /// Force the merge of address-tied varnodes (`mergeAddrTied`).
    ///
    /// For each set of address-tied varnodes with the same size and storage address, merge them
    /// into a single variable. The merges are forced, so any cover intersection is resolved by
    /// altering the data-flow, which involves inserting `COPY` ops and unique varnodes.
    ///
    /// # Errors
    /// A forced merge is not possible.
    pub fn merge_addr_tied(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let mut startiter = fd.graph.ir.vbank.begin_loc();
        while let Some(first) = startiter.id() {
            let spc = fd.graph.ir.vbank[first].space();
            let space_type = env.arch.spaces().space(spc).space_type();
            if space_type != SpaceType::Processor && space_type != SpaceType::SpaceBase {
                startiter = fd.graph.ir.vbank.end_loc_space(spc, env.arch.spaces()); // Skip over the whole space
                continue;
            }
            let finaliter = fd.graph.ir.vbank.end_loc_space(spc, env.arch.spaces());
            while let Some(vn) = startiter.id() {
                if startiter.id() == finaliter.id() {
                    break;
                }
                let v = &fd.graph.ir.vbank[vn];
                if v.is_free() {
                    startiter = fd.graph.ir.vbank.end_loc_class(v.size(), &v.addr(), crate::decompiler::core::ir::DefClass::Free); // Skip over any free varnodes
                    continue;
                }
                let mut bounds = Vec::new();
                let flags = fd.graph.ir.vbank.overlap_loc(startiter, &mut bounds); // Collect maximally overlapping range of varnodes
                let max = bounds.len() - 1; // Index of last iterator
                if flags & vf::ADDRTIED != 0 {
                    self.unify_address(fd, env, startiter, bounds[max])?;
                    let mut i = 0;
                    while i < max {
                        // Skip last iterator
                        let range: Vec<VarnodeId> = fd.graph.ir.vbank.loc_iter(bounds[i], bounds[i + 1]).collect();
                        self.merge_range_must(fd, &env.view(), &range)?;
                        i += 2;
                    }
                    if max > 2 {
                        let vn1 = bounds[0].id().ok_or_else(|| CoreError::low("Empty range of varnodes"))?;
                        let mut i = 2;
                        while i < max {
                            let vn2 = bounds[i].id().ok_or_else(|| CoreError::low("Empty range of varnodes"))?;
                            let off = fd.graph.ir.vbank[vn2].offset().wrapping_sub(fd.graph.ir.vbank[vn1].offset()) as i32;
                            let (h1, h2) = (fd.require_high(vn1)?, fd.require_high(vn2)?);
                            fd.highs.group_with(h2, off, h1, &fd.graph.ir.vbank)?;
                            i += 2;
                        }
                    }
                }
                startiter = bounds[max];
            }
        }
        Ok(())
    }

    /// Merge together the varnodes mapped to entries of the same symbol (`mergeMultiEntry`).
    ///
    /// A symbol with more than one entry may attach to more than one varnode, which need to be
    /// merged to represent a single variable.
    ///
    /// # Errors
    /// A variable has no member.
    pub fn merge_multi_entry(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let Some(scope) = fd.scope_local() else { return Ok(()) };
        let symbols: Vec<_> = env.db.scope(scope).multi_entry_symbols().collect();
        for symbol in symbols {
            let entries: Vec<_> = env.db.symbol(symbol).entries().to_vec();
            let sym_size = env.types.get(env.db.symbol(symbol).type_id()).size();
            let mut merge_list: Vec<VarnodeId> = Vec::new();
            let (mut merge_count, mut skip_count, mut conflict_count) = (0, 0, 0);
            for entry in entries {
                let prev_size = merge_list.len();
                if env.db.entry(entry).size() != sym_size {
                    continue;
                }
                merge_list.extend(fd.find_linked_varnodes(&env.view(), entry));
                if merge_list.len() == prev_size {
                    skip_count += 1; // Did not discover any varnodes corresponding to a particular entry
                }
            }
            if merge_list.is_empty() {
                continue;
            }
            let high = fd.require_high(merge_list[0])?;
            self.test_cache.update_high(fd, high);
            for &vn in &merge_list {
                let new_high = fd.require_high(vn)?;
                if new_high == high {
                    continue; // Varnodes already merged
                }
                self.test_cache.update_high(fd, new_high);
                let view = env.view();
                if !merge_test_required(fd, &view, high, new_high)? || !self.merge(fd, &view, high, new_high, false)? {
                    env.db.symbols[symbol].set_merge_problems();
                    fd.highs.set_unmerged(new_high);
                    conflict_count += 1;
                    continue;
                }
                merge_count += 1;
            }
            if skip_count != 0 || conflict_count != 0 {
                let mut s = String::from("Unable to");
                if merge_count != 0 {
                    s.push_str(" fully");
                }
                s.push_str(&format!(" merge symbol: {}", env.db.symbol(symbol).name()));
                if skip_count > 0 {
                    s.push_str(" -- Some instance varnodes not found.");
                }
                if conflict_count > 0 {
                    s.push_str(" -- Some merges are forbidden");
                }
                fd.warning_header(&s);
            }
        }
        Ok(())
    }
}
