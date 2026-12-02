//! Transforms that shrink, split and divide varnodes holding smaller logical values (`subflow.cc`,
//! `subflow.hh`), task D20.
//!
//! | module | C++ | contents |
//! |---|---|---|
//! | [`subvariable`] | `SubvariableFlow` | shrink a big varnode carrying a smaller logical value |
//! | [`split_flow`] | `SplitFlow` | split varnodes holding two logical values |
//! | [`subfloat`] | `SubfloatFlow` | lower the precision of a float flow |
//! | [`lane_divide`] | `LaneDivide` | split data-flow on laned registers |
//! | [`split_datatype`] | `SplitDatatype` | split `COPY`/`LOAD`/`STORE` on composite data-types |
//!
//! The `Rule*` classes of `subflow.cc` are not here: they belong to the rule batches and call the
//! public API of these types (see `docs/decompiler-shapes.md`, D20).
//!
//! A *trace* only reads the function (`&Funcdata`, `&FuncEnv`); the *apply* step edits it.

pub mod lane_divide;
pub mod split_datatype;
pub mod split_flow;
pub mod subfloat;
pub mod subvariable;

#[cfg(test)]
mod tests;

pub use lane_divide::LaneDivide;
pub use split_datatype::SplitDatatype;
pub use split_flow::SplitFlow;
pub use subfloat::SubfloatFlow;
pub use subvariable::SubvariableFlow;

use super::error::{CoreError, CoreResult};
use super::funcdata::{FuncEnv, Funcdata};
use super::ir::{OpId, PcodeOp, Varnode, VarnodeId};
use super::types::Metatype;

/// The read-only view a trace works through: the function and its environment.
#[derive(Clone, Copy)]
pub(crate) struct Cx<'c, 'e, 'a> {
    pub fd: &'c Funcdata,
    pub env: FuncEnv<'e, 'a>,
}

impl<'c, 'e, 'a> Cx<'c, 'e, 'a> {
    pub fn new(fd: &'c Funcdata, env: &FuncEnv<'e, 'a>) -> Self {
        Cx { fd, env: *env }
    }

    /// The varnode `v`.
    pub fn vn(&self, v: VarnodeId) -> &'c Varnode {
        &self.fd.graph.ir.vbank[v]
    }

    /// The op `op`.
    pub fn op(&self, op: OpId) -> &'c PcodeOp {
        &self.fd.graph.ir.obank[op]
    }

    /// The input `slot` of `op` (`op->getIn(slot)`).
    pub fn inp(&self, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
        self.op(op).input(slot).ok_or_else(|| CoreError::low("transform traced an op with a cleared input"))
    }

    /// The output of `op` (`op->getOut()`).
    pub fn out(&self, op: OpId) -> CoreResult<VarnodeId> {
        self.op(op).output().ok_or_else(|| CoreError::low("transform traced an op with no output"))
    }

    /// The slot of `op` that reads `vn` (`op->getSlot(vn)`).
    pub fn slot(&self, op: OpId, vn: VarnodeId) -> CoreResult<usize> {
        self.op(op).get_slot(vn).ok_or_else(|| CoreError::low("varnode is not an input of its descendant"))
    }

    /// The meta-type of the data-type of `v`.
    pub fn metatype(&self, v: VarnodeId) -> Metatype {
        self.env.types.get(self.vn(v).ty()).metatype()
    }

    /// The size of the data-type of `v`.
    pub fn type_size(&self, v: VarnodeId) -> i32 {
        self.env.types.get(self.vn(v).ty()).size()
    }

    /// A copy of the descendants of `v` (a trace walks the list while it creates placeholders).
    pub fn descend(&self, v: VarnodeId) -> Vec<OpId> {
        self.vn(v).descend().to_vec()
    }

    /// `Varnode::isZeroExtended`.
    pub fn is_zero_extended(&self, v: VarnodeId, base_size: i32) -> bool {
        Varnode::is_zero_extended(v, base_size, &self.fd.graph.ir.vbank, &self.fd.graph.view())
    }
}
