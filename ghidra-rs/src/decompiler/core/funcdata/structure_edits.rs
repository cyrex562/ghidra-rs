//! [`StructureEdits`] for a function: the `Funcdata` calls the structured blocks make
//! (`opFlipInPlaceTest/Execute`, `opNormalizeFlip`, `moveRespectingCover`) while the block code
//! holds the function's [`FuncGraph`].
//!
//! The block methods take `&mut FuncGraph` and an edits object at the same time, but the real
//! `Funcdata` owns the graph. [`Funcdata::with_structure_edits`] therefore *lends* the graph out:
//! it is moved out of the function (a fresh empty graph stands in), the closure runs on it, and it
//! is moved back. Inside an edit the graph is swapped back in for the duration of the `Funcdata`
//! call, so those calls see exactly the state the block code is working on.

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::block_struct::StructureEdits;
use crate::decompiler::core::ir::{FuncGraph, OpId};
use crate::decompiler::core::space_manager::AddrSpaceManager;

use super::op_rewrite::flip_in_place_test_ir;
use super::{FuncEnvMut, Funcdata};

/// The `Funcdata` side of [`StructureEdits`]. Created by [`Funcdata::with_structure_edits`].
pub struct FuncEdits<'f, 'x, 'e, 'a> {
    fd: &'f mut Funcdata,
    env: &'x mut FuncEnvMut<'e, 'a>,
    analyze_for_loops: bool,
    err: Option<CoreError>,
}

impl FuncEdits<'_, '_, '_, '_> {
    /// Run `f` on the function with the lent `graph` swapped back in, remembering the first error.
    fn with_graph<R>(
        &mut self,
        graph: &mut FuncGraph,
        f: impl FnOnce(&mut Funcdata, &mut FuncEnvMut<'_, '_>) -> CoreResult<R>,
    ) -> Option<R> {
        std::mem::swap(&mut self.fd.graph, graph);
        let res = f(self.fd, self.env);
        std::mem::swap(&mut self.fd.graph, graph);
        match res {
            Ok(r) => Some(r),
            Err(e) => {
                self.err.get_or_insert(e);
                None
            }
        }
    }
}

impl StructureEdits for FuncEdits<'_, '_, '_, '_> {
    fn analyze_for_loops(&self) -> bool {
        self.analyze_for_loops
    }

    fn spaces(&self) -> &AddrSpaceManager {
        self.env.arch.spaces()
    }

    fn op_flip_in_place_test(
        &mut self,
        graph: &FuncGraph,
        cbranch: OpId,
        fliplist: &mut Vec<OpId>,
        allow_op_removal: bool,
    ) -> i32 {
        flip_in_place_test_ir(&graph.ir, cbranch, fliplist, allow_op_removal)
    }

    fn op_flip_in_place_execute(&mut self, graph: &mut FuncGraph, fliplist: &[OpId]) {
        self.with_graph(graph, |fd, env| fd.op_flip_in_place_execute(env, fliplist));
    }

    fn op_normalize_flip(&mut self, graph: &mut FuncGraph, cbranch: OpId) {
        self.with_graph(graph, |fd, env| fd.op_normalize_flip(env, cbranch));
    }

    fn move_respecting_cover(&mut self, graph: &mut FuncGraph, op: OpId, last_op: OpId) -> bool {
        self.with_graph(graph, |fd, _| fd.move_respecting_cover(op, last_op)).unwrap_or(false)
    }
}

impl Funcdata {
    /// Run `f` over the function's graph together with a [`StructureEdits`] that carries out the
    /// `Funcdata` edits of the structured blocks. `analyze_for_loops` is the architecture option of
    /// that name.
    ///
    /// # Errors
    /// The first error any of the edits hit (the block code itself cannot fail on them).
    pub fn with_structure_edits<R>(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        analyze_for_loops: bool,
        f: impl FnOnce(&mut FuncGraph, &mut FuncEdits<'_, '_, '_, '_>) -> R,
    ) -> CoreResult<R> {
        let stand_in = FuncGraph::new(self.uniq_space, self.uniq_base);
        let mut graph = std::mem::replace(&mut self.graph, stand_in);
        let mut edits = FuncEdits { fd: self, env, analyze_for_loops, err: None };
        let r = f(&mut graph, &mut edits);
        let err = edits.err.take();
        self.graph = graph;
        match err {
            Some(e) => Err(e),
            None => Ok(r),
        }
    }
}
