//! The SSA graph of one function: varnodes, their sorted indexes and their scopes
//! (`varnode.hh/.cc`, `cover.hh/.cc`), plus the id scaffolding shared by every IR task.
//!
//! # The IR graph shape (convention 4)
//!
//! `Funcdata` (D13) owns one arena per node kind and nothing else owns a node:
//!
//! | node | id | arena | defined in |
//! |---|---|---|---|
//! | varnode | [`VarnodeId`] | [`VarnodeBank`] (`SlotMap<VarnodeId, Varnode>` + sorted indexes) | this module (D5) |
//! | p-code op | [`OpId`] | op arena + `PcodeOpBank` | D6 |
//! | flow block | [`BlockId`] | block arena | D7 |
//!
//! Edges are ids: a varnode holds `def: Option<OpId>` and `descend: Vec<OpId>`; an op (D6) holds
//! `output: Option<VarnodeId>` and `inputs: Vec<Option<VarnodeId>>`. The ids are generational
//! (`slotmap::new_key_type!`), so an id that outlives its node is detected, not aliased.
//!
//! Two consequences every later task should follow:
//!
//! 1. **Collect ids, then mutate.** An id is `Copy`, so a transform copies the ids it needs
//!    (`bank[vn].descend().to_vec()`) before taking `&mut` on the arenas, instead of holding a
//!    borrow across the mutation as C++ holds a pointer or iterator.
//! 2. **The bank does not own ops.** Operations that must look at ops or blocks are generic over
//!    the small traits in [`op_view`] ([`OpView`], [`OpLinks`], [`BlockView`], [`CoverContext`]);
//!    `Funcdata` implements them over its arenas. This is what lets this module precede the op
//!    and block ports with no cycle and no `dyn`.
//!
//! # Layout
//!
//! | module | contents |
//! |---|---|
//! | [`ids`] | [`VarnodeId`], [`OpId`], [`BlockId`] |
//! | [`op_view`] | the traits through which varnode and cover code see ops and blocks |
//! | [`varnode`] | [`Varnode`], the flag constants |
//! | [`varnode_bank`] | [`VarnodeBank`], [`LocKey`]/[`DefKey`], [`LocPos`]/[`DefPos`] |
//! | [`varnode_graph`] | shadow/contiguity queries over varnodes and their defining ops |
//! | [`cover`] | [`Cover`], [`CoverBlock`], [`CoverPoint`], [`PcodeOpSet`] |
//!
//! Design decisions are recorded in `docs/decompiler-shapes.md` (D5).

pub mod cover;
pub mod ids;
pub mod op_view;
pub mod varnode;
pub mod varnode_bank;
pub mod varnode_graph;

#[cfg(test)]
mod tests;

pub use cover::{Cover, CoverBlock, CoverPoint, PcodeOpSet};
pub use ids::{BlockId, OpId, VarnodeId};
pub use op_view::{BlockView, CoverContext, OpLinks, OpView};
pub use varnode::{addl_flags, varnode_flags, Varnode};
pub use varnode_bank::{DefClass, DefKey, DefPos, LocKey, LocPos, VarnodeBank};
pub use varnode_graph::{
    contiguous_test, copy_shadow, find_contiguous_whole, find_piece_shadow, find_subpiece_shadow,
    partial_copy_shadow,
};
