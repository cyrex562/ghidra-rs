//! The `Funcdata` side of merging (`funcdata.hh`: `getMerge`, and the calls the merge actions make
//! on it). `Funcdata` owns the [`Merge`] state; each forwarder moves the state out for the duration
//! of the call so the merge code can borrow the function mutably.

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{HighId, LocPos, OpId, VarnodeId};
use crate::decompiler::core::merge::Merge;
use crate::decompiler::core::typeop::TypeOpTable;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnv, FuncEnvMut, Funcdata};

impl Funcdata {
    /// The merge state (`getMerge`).
    pub fn merge_state(&self) -> &Merge {
        &self.covermerge
    }

    /// Run `f` with the merge state and the function (the idiom behind every forwarder). The
    /// state is put back also when `f` fails.
    pub fn with_merge<R>(&mut self, f: impl FnOnce(&mut Merge, &mut Funcdata) -> R) -> R {
        let mut merge = std::mem::take(&mut self.covermerge);
        let res = f(&mut merge, self);
        self.covermerge = merge;
        res
    }

    /// Clear the cached data of the last merge process (`Merge::clear`), and the registered roots
    /// of `CONCAT` trees.
    pub fn clear_merge(&mut self) {
        self.covermerge.clear();
        self.proto_partial_roots.clear();
    }

    /// Register the root of an unmapped tree of `PIECE` ops with the merge process
    /// (`Merge::registerProtoPartialRoot`). `vn` is the output of the root op; its tree is
    /// grouped into one variable by [`group_partials`](Self::group_partials).
    ///
    /// # Errors
    /// The varnode is not written.
    pub fn register_proto_partial_root(&mut self, vn: VarnodeId) -> CoreResult<()> {
        let def = self
            .graph
            .ir
            .vbank[vn]
            .def()
            .ok_or_else(|| CoreError::low("Root of a CONCAT tree is not written"))?;
        self.proto_partial_roots.push(def);
        Ok(())
    }

    /// Take the registered roots of unmapped `CONCAT` trees, leaving the list empty.
    pub fn take_proto_partial_roots(&mut self) -> Vec<OpId> {
        std::mem::take(&mut self.proto_partial_roots)
    }

    /// Does the cover of `vn` contain `op` (`vn->getCover()->contain(op,max)`)? The cover is
    /// rebuilt first if it is dirty. `max` is 1 to test for any containment, 2 to force interior
    /// containment.
    pub fn cover_contains(&mut self, vn: VarnodeId, op: OpId, max: i32) -> bool {
        let bblocks = self.graph.bblocks();
        let graph = &mut self.graph;
        let ir = &mut graph.ir;
        let ctx = crate::decompiler::core::ir::OpBlocks {
            ops: &ir.obank,
            blocks: crate::decompiler::core::ir::GraphView::new(&graph.blocks, bblocks),
        };
        match ir.vbank.cover(vn, &ctx) {
            Some(c) => c.contain(op, max, &ctx),
            None => false,
        }
    }

    /// Mark a varnode as *implied* and its inputs' covers dirty (`Merge::markImplied`).
    pub fn mark_implied(&mut self, vn: VarnodeId) {
        Merge::mark_implied(self, vn);
    }

    /// Merge the inputs and outputs of the ops of one op-code where possible (`mergeOpcode`).
    ///
    /// # Errors
    /// See [`Merge::merge_opcode`].
    pub fn merge_opcode(&mut self, env: &FuncEnv<'_, '_>, opc: OpCode) -> CoreResult<()> {
        self.with_merge(|m, fd| m.merge_opcode(fd, env, opc))
    }

    /// Speculatively merge the variables of the same data-type over the whole function
    /// (`mergeByDatatype(beginLoc(), endLoc())`).
    ///
    /// # Errors
    /// See [`Merge::merge_by_datatype`].
    pub fn merge_by_datatype(&mut self, env: &FuncEnv<'_, '_>) -> CoreResult<()> {
        self.with_merge(|m, fd| m.merge_by_datatype_all(fd, env))
    }

    /// As [`merge_by_datatype`](Self::merge_by_datatype), over a range of the location index.
    ///
    /// # Errors
    /// See [`Merge::merge_by_datatype`].
    pub fn merge_by_datatype_range(&mut self, env: &FuncEnv<'_, '_>, from: LocPos, to: LocPos) -> CoreResult<()> {
        self.with_merge(|m, fd| m.merge_by_datatype_range(fd, env, from, to))
    }

    /// Force the merge of address-tied varnodes (`mergeAddrTied`).
    ///
    /// # Errors
    /// See [`Merge::merge_addr_tied`].
    pub fn merge_addr_tied(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.with_merge(|m, fd| m.merge_addr_tied(fd, env))
    }

    /// Force the merge of the inputs and outputs of `MULTIEQUAL` and `INDIRECT` ops
    /// (`mergeMarker`).
    ///
    /// # Errors
    /// See [`Merge::merge_marker`].
    pub fn merge_marker(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.with_merge(|m, fd| m.merge_marker(fd, env))
    }

    /// Group the registered trees of `PIECE` ops into variable groups (`groupPartials`).
    ///
    /// # Errors
    /// See [`Merge::group_partials`].
    pub fn group_partials(&mut self, env: &FuncEnv<'_, '_>) -> CoreResult<()> {
        self.with_merge(|m, fd| m.group_partials(fd, env))
    }

    /// Speculatively merge the inputs and outputs of single ops (`mergeAdjacent`).
    ///
    /// # Errors
    /// See [`Merge::merge_adjacent`].
    pub fn merge_adjacent(&mut self, env: &mut FuncEnvMut<'_, '_>, ops: &TypeOpTable) -> CoreResult<()> {
        self.with_merge(|m, fd| m.merge_adjacent(fd, env, ops))
    }

    /// Merge the varnodes mapped to entries of one symbol (`mergeMultiEntry`).
    ///
    /// # Errors
    /// See [`Merge::merge_multi_entry`].
    pub fn merge_multi_entry(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.with_merge(|m, fd| m.merge_multi_entry(fd, env))
    }

    /// Hide shadow varnodes of a variable by consolidating `COPY` chains (`hideShadows`). Returns
    /// `true` if the data-flow changed.
    ///
    /// # Errors
    /// See [`Merge::hide_shadows`].
    pub fn hide_shadows(&mut self, env: &mut FuncEnvMut<'_, '_>, high: HighId) -> CoreResult<bool> {
        self.with_merge(|m, fd| m.hide_shadows(fd, env, high))
    }

    /// Reduce the `COPY`s that merging inserted (`processCopyTrims`).
    ///
    /// # Errors
    /// See [`Merge::process_copy_trims`].
    pub fn process_copy_trims(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.with_merge(|m, fd| m.process_copy_trims(fd, env))
    }

    /// Mark the internal and redundant `COPY`, `PIECE` and `SUBPIECE` ops as non-printing
    /// (`markInternalCopies`).
    ///
    /// # Errors
    /// See [`Merge::mark_internal_copies`].
    pub fn mark_internal_copies(&mut self, env: &FuncEnv<'_, '_>) -> CoreResult<()> {
        self.with_merge(|m, fd| m.mark_internal_copies(fd, env))
    }

    /// Would inflating the cover of `a` by the cover of `high` cause an intersection
    /// (`inflateTest`)?
    ///
    /// # Errors
    /// See [`Merge::inflate_test`].
    pub fn inflate_test(&mut self, env: &FuncEnv<'_, '_>, a: VarnodeId, high: HighId) -> CoreResult<bool> {
        self.with_merge(|m, fd| m.inflate_test(fd, env, a, high))
    }

    /// Test a variable against a list of others for cover intersections, adding it to the list if
    /// there are none (`mergeTest`).
    ///
    /// # Errors
    /// See [`Merge::merge_test`].
    pub fn merge_test(&mut self, env: &FuncEnv<'_, '_>, high: HighId, tmplist: &mut Vec<HighId>) -> CoreResult<bool> {
        self.with_merge(|m, fd| m.merge_test(fd, env, high, tmplist))
    }

    /// Check that no variable has an internal cover intersection (`verifyHighCovers`).
    ///
    /// # Errors
    /// See [`Merge::verify_high_covers`].
    pub fn verify_high_covers(&mut self) -> CoreResult<()> {
        Merge::verify_high_covers(self)
    }
}
