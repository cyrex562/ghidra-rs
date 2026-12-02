//! The control-flow structuring algorithm (`blockaction.hh/.cc`, the classes that are not
//! `Action`s): [`FloatingEdge`], [`LoopBody`], [`TraceDAG`] and [`CollapseStructure`].
//!
//! Given a graph of [`Copy`](crate::decompiler::core::ir::BlockKind::Copy) blocks mirroring the
//! basic blocks of a function, [`CollapseStructure::collapse_all`] repeatedly collapses
//! sub-graphs into the structured block kinds of
//! [`BlockKind`](crate::decompiler::core::ir::BlockKind) (list, if, while-do, do-while,
//! infinite loop, switch, goto, ...), marking edges as unstructured `goto`s where no rule applies.
//!
//! Not in this module: the `Action` subclasses of `blockaction.cc` (they wait for the action
//! framework) and `ConditionalJoin` (it needs `Funcdata` edits not yet ported). See the C2 section
//! of `docs/decompiler-shapes.md`.

mod collapse;
mod loop_body;
mod trace_dag;

#[cfg(test)]
mod tests;

pub use collapse::CollapseStructure;
pub use loop_body::{FloatingEdge, LoopBody};
pub use trace_dag::TraceDAG;
