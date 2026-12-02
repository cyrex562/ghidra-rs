//! The cache of cover-intersection tests between high-level variables (`HighIntersectTest`,
//! `HighEdge` of `variable.hh`) and the set of ops that can reach stack variables through an
//! alias (`StackAffectingOps` of `merge.hh`).

use std::collections::{HashMap, HashSet};

use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnv, Funcdata};
use crate::decompiler::core::ir::varnode_graph::{copy_shadow, partial_copy_shadow};
use crate::decompiler::core::ir::{
    Cover, HighId, OpId, OpView, PcodeOpSet, VarnodeBank, VarnodeId,
};
use crate::decompiler::core::ir::high_variable::HighBank;
use crate::decompiler::opcodes::op_code::OpCode;

use super::cover_of;

/// The set of `CALL` and `STORE` ops that might indirectly affect stack variables
/// (`StackAffectingOps`).
///
/// An address-tied variable with aliases is in scope across a call or a store through a pointer
/// even if it is never read afterwards, so another variable whose cover crosses such an op
/// intersects it. Given an intersection of a cover with an op of this set,
/// [`affects_test`](Self::affects_test) does the secondary test of whether the variable is really
/// modified by the op.
#[derive(Clone, Debug, Default)]
pub struct StackAffectingOps {
    set: PcodeOpSet,
}

impl StackAffectingOps {
    /// An unpopulated set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Has the set been filled since the last [`clear`](Self::clear)?
    pub fn is_populated(&self) -> bool {
        self.set.is_populated()
    }

    /// Forget the ops (`PcodeOpSet::clear`).
    pub fn clear(&mut self) {
        self.set.clear();
    }

    /// Fill the set with the calls of the function and its valid `STORE` guards (`populate`).
    pub fn populate(&mut self, fd: &Funcdata) {
        for i in 0..fd.num_calls() {
            if let Some(fc) = fd.call_spec(fd.call_specs_at(i)) {
                self.set.add_op(fc.op());
            }
        }
        for guard in fd.store_guards() {
            if guard.is_valid(&fd.graph.ir.obank, OpCode::CpuiStore) {
                self.set.add_op(guard.op());
            }
        }
        self.set.finalize(&fd.graph.view());
    }

    /// Does `op`, which is in the set, affect the storage of `vn` (`affectsTest`)? A `STORE`
    /// with a guard record affects it only if the guard covers its address.
    pub fn affects_test(fd: &Funcdata, op: OpId, vn: VarnodeId) -> bool {
        if fd.graph.ir.obank[op].code() == OpCode::CpuiStore {
            return match fd.store_guard(op) {
                None => true,
                Some(guard) => guard.is_guarded(&fd.graph.ir.vbank[vn].addr()),
            };
        }
        // We could conceivably do secondary testing of CALL ops here
        true
    }
}

/// A cache of cover-intersection tests for high-level variables (`HighIntersectTest`).
///
/// [`intersection`](Self::intersection) is the full test, taking overlapping pieces, copy shadows
/// and aliased stack variables into account. The result is cached for the pair, and the cache
/// looks at the variables' dirty bits to know whether its tests are stale. The cover of a
/// variable can be updated without a test by [`update_high`](Self::update_high), which keeps the
/// cached tests accurate; when two variables are about to be merged
/// [`move_intersect_tests`](Self::move_intersect_tests) carries the tests over.
#[derive(Clone, Debug, Default)]
pub struct HighIntersectTest {
    affecting_ops: StackAffectingOps,
    /// The cached tests; both `(a, b)` and `(b, a)` are stored (`highedgemap`).
    highedgemap: HashMap<HighId, HashMap<HighId, bool>>,
}

/// Bring the cover of every member of `h` up to date, so it can be read through
/// [`Varnode::cover_raw`](crate::decompiler::core::ir::Varnode::cover_raw).
fn refresh_members(highs: &HighBank, vbank: &mut VarnodeBank, ctx: &impl crate::decompiler::core::ir::CoverContext, h: HighId) {
    for &vn in highs[h].instances() {
        vbank.update_cover(vn, ctx);
    }
}

impl HighIntersectTest {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop the cached tests (`clear`).
    pub fn clear(&mut self) {
        self.highedgemap.clear();
    }

    /// Drop the cached tests and the set of stack-affecting ops (what `Merge::clear` does with
    /// its two members).
    pub fn clear_all(&mut self) {
        self.highedgemap.clear();
        self.affecting_ops.clear();
    }

    /// Is the test between `a` and `b` cached? Only for tests; `None` if it is not.
    pub fn cached(&self, a: HighId, b: HighId) -> Option<bool> {
        self.highedgemap.get(&a).and_then(|m| m.get(&b)).copied()
    }

    /// The number of cached directed tests.
    pub fn cached_count(&self) -> usize {
        self.highedgemap.values().map(HashMap::len).sum()
    }

    fn set_edge(&mut self, a: HighId, b: HighId, res: bool) {
        self.highedgemap.entry(a).or_default().insert(b, res);
        self.highedgemap.entry(b).or_default().insert(a, res);
    }

    /// Remove the cached tests of every pair that contains `high` (`purgeHigh`).
    fn purge_high(&mut self, high: HighId) {
        if let Some(row) = self.highedgemap.remove(&high) {
            for b in row.keys() {
                if let Some(other) = self.highedgemap.get_mut(b) {
                    other.remove(&high);
                }
            }
        }
    }

    /// Translate the cached tests of `high2` into tests of `high1`, before the two are merged and
    /// `high2` is freed (`moveIntersectTests`).
    ///
    /// The intersections `high2` is known to have stay valid for the merged variable. A "no
    /// intersection" test of `high1` only stays valid if `high2` had the same test against that
    /// variable; the rest are dropped.
    pub fn move_intersect_tests(&mut self, high1: HighId, high2: HighId) {
        let mut yesinter: Vec<HighId> = Vec::new(); // Highs that high2 intersects
        let mut nointer: HashSet<HighId> = HashSet::new(); // Highs that high2 does not intersect
        if let Some(row) = self.highedgemap.get(&high2) {
            for (&b, &res) in row {
                if b == high1 {
                    continue;
                }
                if res {
                    yesinter.push(b); // Save all high2's intersections as they are still valid
                } else {
                    nointer.insert(b);
                }
            }
        }
        self.purge_high(high2);

        let stale: Vec<HighId> = match self.highedgemap.get(&high1) {
            Some(row) => row.iter().filter(|&(b, &res)| !res && !nointer.contains(b)).map(|(&b, _)| b).collect(),
            None => Vec::new(),
        };
        for b in stale {
            // Delete both edges of the test
            if let Some(row) = self.highedgemap.get_mut(&high1) {
                row.remove(&b);
            }
            if let Some(row) = self.highedgemap.get_mut(&b) {
                row.remove(&high1);
            }
        }
        // Reinsert high2's intersection==true tests for high1 now
        for b in yesinter {
            self.set_edge(high1, b, true);
        }
    }

    /// Make sure the cover of `a` is up to date, dropping its cached tests if it was not
    /// (`updateHigh`). Returns `true` if the variable was not dirty.
    pub fn update_high(&mut self, fd: &mut Funcdata, a: HighId) -> bool {
        let (highs, vbank, ctx) = parts!(fd);
        highs.sync_cover_dirty(a, vbank);
        if !highs[a].is_cover_dirty() {
            return true;
        }
        highs.update_cover(a, vbank, &ctx);
        self.purge_high(a);
        false
    }

    /// Gather the members of `a` whose cover meets `cover` on block `blk` (`gatherBlockVarnodes`).
    fn gather_block_varnodes(
        highs: &HighBank,
        vbank: &VarnodeBank,
        ctx: &impl OpView,
        a: HighId,
        blk: i32,
        cover: &Cover,
    ) -> Vec<VarnodeId> {
        let mut res = Vec::new();
        for &vn in highs[a].instances() {
            if 1 < cover_of(vbank, vn).intersect_by_block(blk, cover, ctx) {
                res.push(vn);
            }
        }
        res
    }

    /// Do the members of `a` intersect `blist` on block `blk` in a way that is not a copy shadow
    /// (`testBlockIntersection`)? `rel_off` is the byte offset of `a` relative to the varnodes.
    #[allow(clippy::too_many_arguments)]
    fn test_block_intersection(
        highs: &HighBank,
        vbank: &VarnodeBank,
        ctx: &impl OpView,
        spaces: &crate::decompiler::core::space_manager::AddrSpaceManager,
        a: HighId,
        blk: i32,
        cover: &Cover,
        rel_off: i32,
        blist: &[VarnodeId],
    ) -> bool {
        for &vn in highs[a].instances() {
            if 2 > cover_of(vbank, vn).intersect_by_block(blk, cover, ctx) {
                continue;
            }
            for &vn2 in blist {
                if 1 < cover_of(vbank, vn2).intersect_by_block(blk, cover_of(vbank, vn), ctx) {
                    if vbank[vn].size() == vbank[vn2].size() {
                        if !copy_shadow(vbank, ctx, vn, vn2) {
                            return true;
                        }
                    } else if !partial_copy_shadow(vbank, ctx, vn, vn2, rel_off, spaces) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Do `a` and `b` intersect on the block with index `blk` (`blockIntersection`)?
    fn block_intersection(
        highs: &HighBank,
        vbank: &VarnodeBank,
        ctx: &impl OpView,
        spaces: &crate::decompiler::core::space_manager::AddrSpaceManager,
        a: HighId,
        b: HighId,
        blk: i32,
    ) -> bool {
        let a_cover = highs.cover(a);
        let b_cover = highs.cover(b);
        let blist = Self::gather_block_varnodes(highs, vbank, ctx, b, blk, a_cover);
        if Self::test_block_intersection(highs, vbank, ctx, spaces, a, blk, b_cover, 0, &blist) {
            return true;
        }
        if let Some(pa) = highs[a].piece() {
            let base_off = highs.piece(pa).offset();
            for &q in highs.piece(pa).intersections() {
                let inter = highs.piece(q);
                let off = inter.offset() - base_off;
                if Self::test_block_intersection(highs, vbank, ctx, spaces, inter.high(), blk, b_cover, off, &blist) {
                    return true;
                }
            }
        }
        if let Some(pb) = highs[b].piece() {
            let b_base_off = highs.piece(pb).offset();
            for &r in highs.piece(pb).intersections() {
                let b_piece = highs.piece(r);
                let b_off = b_piece.offset() - b_base_off;
                let blist = Self::gather_block_varnodes(highs, vbank, ctx, b_piece.high(), blk, a_cover);
                if Self::test_block_intersection(highs, vbank, ctx, spaces, a, blk, b_cover, -b_off, &blist) {
                    return true;
                }
                if let Some(pa) = highs[a].piece() {
                    let base_off = highs.piece(pa).offset();
                    for &q in highs.piece(pa).intersections() {
                        let inter = highs.piece(q);
                        let off = (inter.offset() - base_off) - b_off;
                        if off > 0 && off >= b_piece.size() {
                            continue; // Do a piece and b piece intersect at all
                        }
                        if off < 0 && -off >= inter.size() {
                            continue;
                        }
                        if Self::test_block_intersection(highs, vbank, ctx, spaces, inter.high(), blk, b_cover, off, &blist)
                        {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// Might `untied` intersect the address-tied variable `tied` at a call
    /// (`testUntiedCallIntersection`)?
    ///
    /// A local address-tied variable with aliases is in scope during calls even if it is not read
    /// afterwards, so a variable whose cover crosses a call or an aliasing store intersects it.
    fn test_untied_call_intersection(&mut self, fd: &mut Funcdata, tied: HighId, untied: HighId) -> CoreResult<bool> {
        let vn = {
            let (highs, vbank, _) = parts!(fd);
            // If the address tied part is global, we do not need to test for crossings, as the
            // address forcing mechanism should act as a placeholder across calls
            if highs.is_persist(tied, vbank) {
                return Ok(false);
            }
            let vn = highs.tied_varnode(tied, vbank)?;
            if vbank[vn].has_no_local_alias() {
                return Ok(false); // A local variable is only in scope if it has aliases
            }
            vn
        };
        if !self.affecting_ops.is_populated() {
            self.affecting_ops.populate(fd);
        }
        let fd: &Funcdata = fd;
        let ctx = fd.graph.view();
        Ok(fd.highs.cover(untied).intersect_op_set(&self.affecting_ops.set, vn, &ctx, |op, v| {
            StackAffectingOps::affects_test(fd, op, v)
        }))
    }

    /// Test the covers of two variables for an intersection that prevents merging them, and cache
    /// the result (`intersection`).
    ///
    /// # Errors
    /// An address-tied variable has no address-tied member.
    pub fn intersection(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>, a: HighId, b: HighId) -> CoreResult<bool> {
        if a == b {
            return Ok(false);
        }
        let ares = self.update_high(fd, a);
        let bres = self.update_high(fd, b);
        if ares && bres {
            // If neither high was dirty
            if let Some(res) = self.cached(a, b) {
                return Ok(res); // Use the previous test
            }
        }
        let mut res = false;
        {
            let (highs, vbank, ctx) = parts!(fd);
            // Every variable whose members' covers are read below
            let mut group: Vec<HighId> = highs.group_highs(a);
            group.extend(highs.group_highs(b));
            for h in group {
                refresh_members(highs, vbank, &ctx, h);
            }
            let spaces = env.arch.spaces();
            let blockisect = highs.cover(a).intersect_list(highs.cover(b), 2, &ctx);
            for blk in blockisect {
                if Self::block_intersection(highs, vbank, &ctx, spaces, a, b, blk) {
                    res = true;
                    break;
                }
            }
        }
        if !res {
            let (a_tied, b_tied) = {
                let (highs, vbank, _) = parts!(fd);
                (highs.is_addr_tied(a, vbank), highs.is_addr_tied(b, vbank))
            };
            if a_tied != b_tied {
                // If one variable is address tied and the other isn't
                res = if a_tied {
                    self.test_untied_call_intersection(fd, a, b)? // Test if the non-tied variable crosses any calls
                } else {
                    self.test_untied_call_intersection(fd, b, a)?
                };
            }
        }
        self.set_edge(a, b, res); // Cache the result
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use slotmap::SlotMap;

    use super::*;

    fn ids(n: usize) -> Vec<HighId> {
        let mut m: SlotMap<HighId, ()> = SlotMap::with_key();
        (0..n).map(|_| m.insert(())).collect()
    }

    #[test]
    fn tests_are_cached_in_both_directions_and_purged_together() {
        let h = ids(3);
        let mut t = HighIntersectTest::new();
        t.set_edge(h[0], h[1], true);
        t.set_edge(h[0], h[2], false);
        assert_eq!((t.cached(h[0], h[1]), t.cached(h[1], h[0])), (Some(true), Some(true)));
        assert_eq!((t.cached(h[2], h[0]), t.cached(h[1], h[2])), (Some(false), None));
        assert_eq!(t.cached_count(), 4);
        t.purge_high(h[0]);
        assert_eq!(t.cached_count(), 0);
        t.set_edge(h[1], h[2], true);
        t.clear();
        assert_eq!(t.cached(h[1], h[2]), None);
    }

    #[test]
    fn moving_the_tests_of_a_merged_variable_keeps_only_what_is_still_known() {
        // high2 is merged into high1. h[2]: high2 intersects it (still true after the merge);
        // h[3]: neither intersects it (still false); h[4]: only high1 knows it does not intersect
        // (unknown now, as high2 may); h[5]: high2 says no, high1 never tested (unknown).
        let h = ids(6);
        let (high1, high2) = (h[0], h[1]);
        let mut t = HighIntersectTest::new();
        t.set_edge(high2, h[2], true);
        t.set_edge(high1, h[3], false);
        t.set_edge(high2, h[3], false);
        t.set_edge(high1, h[4], false);
        t.set_edge(high2, h[5], false);
        t.set_edge(high1, high2, false);
        t.move_intersect_tests(high1, high2);
        assert_eq!(t.cached(high1, h[2]), Some(true));
        assert_eq!(t.cached(h[2], high1), Some(true));
        assert_eq!(t.cached(high1, h[3]), Some(false), "both said no: the merge cannot intersect");
        assert_eq!(t.cached(high1, h[4]), None, "dropped, both directions");
        assert_eq!(t.cached(h[4], high1), None);
        assert_eq!(t.cached(high1, h[5]), None);
        assert_eq!(t.cached(high2, h[2]), None, "nothing of high2 is left");
        assert_eq!(t.cached(h[3], high2), None);
        assert_eq!(t.cached(high1, high2), None);
    }

    #[test]
    fn a_true_test_of_the_kept_variable_survives_the_move() {
        let h = ids(4);
        let mut t = HighIntersectTest::new();
        t.set_edge(h[0], h[2], true);
        t.set_edge(h[1], h[3], true);
        t.move_intersect_tests(h[0], h[1]);
        assert_eq!(t.cached(h[0], h[2]), Some(true));
        assert_eq!(t.cached(h[0], h[3]), Some(true));
        assert_eq!(t.cached(h[3], h[0]), Some(true));
    }
}
