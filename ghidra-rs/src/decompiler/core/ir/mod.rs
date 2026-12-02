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
//! | p-code op | [`OpId`] | [`PcodeOpBank`] (`SlotMap<OpId, PcodeOp>` + sorted/alive/dead/op-code indexes) | D6a |
//! | flow block | [`BlockId`] | [`BlockArena`] (`SlotMap<BlockId, FlowBlock>`) | D7 |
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
//! | [`dynamic_hash`] | [`DynamicHash`], [`ToOpEdge`] (D12): hashes that identify temporaries by their data-flow |
//! | [`op_flags`] | the `PcodeOp` flag constants and [`opcode_flags`] (`TypeOp::opflags`) |
//! | [`pcode_op`] | [`PcodeOp`], [`Chain`], [`BlockOps`] |
//! | [`op_bank`] | [`PcodeOpBank`], [`OpList`], [`OpBlocks`] (the `OpView`/`OpLinks` of the arena), the `iop` encoding |
//! | [`piece_node`] | [`PieceNode`] |
//! | [`op_graph`] | [`IrGraph`]: both arenas plus the `funcdata_op.cc` edit primitives |
//! | [`flow_block`] | [`FlowBlock`], [`BlockKind`], [`BlockEdge`], [`BlockBasic`], the block and edge flag constants |
//! | [`block_arena`] | [`BlockArena`]: edge editing, `BlockGraph` editing, dominators, spanning tree and loops |
//! | [`block_struct`] | the structured kinds (C2): `newBlockIf`/`newBlockWhileDo`/..., `flipInPlaceTest`, `preferComplement`, `finalTransform`, `finalizePrinting` |
//! | [`block_codec`] | `printHeader`/`printTree` and `encode`/`decode` of block trees (C2) |
//! | [`block_basic`] |the `BlockBasic` operations (on [`BlockArena`]): op insertion, `isDoNothing`, `isComplex`, ... |
//! | [`expression`] | `expression.cc`: [`functional_equality`], [`BooleanMatch`], [`TermOrder`], [`AddExpression`] (DY) |
//! | [`bitfield_expression`] | [`BitFieldExpression`], [`InsertExpression`], [`PullExpression`] (DY) |
//! | [`union_resolve`] | [`ResolvedUnion`], [`UnionResolutionCache`] (what `Funcdata` owns), [`UnionContext`] (DY) |
//! | [`union_score`] | [`ScoreUnionFields`] (DY) |
//! | [`union_flow`] | `resolveInFlow`, `findResolve`, `resolveTruncation`, `findTruncation` (DY) |
//! | [`func_graph`] | [`FuncGraph`] (`IrGraph` + blocks), [`GraphView`], and `opInsert`/`opUnlink`/... |
//!
//! Design decisions are recorded in `docs/decompiler-shapes.md` (D5).

pub mod block_arena;
pub mod bitfield_expression;
pub mod block_basic;
pub mod block_codec;
pub mod block_struct;
pub mod cover;
pub mod dynamic_hash;
pub mod expression;
pub mod flow_block;
pub mod func_graph;
pub mod high_variable;
pub mod ids;
pub mod op_bank;
pub mod op_flags;
pub mod op_graph;
pub mod op_view;
pub mod pcode_op;
pub mod piece_node;
pub mod varnode;
pub mod varnode_bank;
pub mod union_flow;
pub mod union_resolve;
pub mod union_score;
pub mod varnode_graph;

#[cfg(test)]
mod block_tests;
#[cfg(test)]
mod block_struct_tests;
#[cfg(test)]
mod expression_tests;
#[cfg(test)]
mod union_fixture;
#[cfg(test)]
mod union_tests;
#[cfg(test)]
mod dynamic_hash_tests;
#[cfg(test)]
mod op_tests;
#[cfg(test)]
mod high_tests;
#[cfg(test)]
mod tests;

pub use block_arena::BlockArena;
pub use bitfield_expression::{
    BitFieldContext, BitFieldExpression, BitFieldRef, HighSymbol, InsertExpression,
    InsertStoreExpression, PullExpression,
};
pub use cover::{Cover, CoverBlock, CoverPoint, PcodeOpSet};
pub use dynamic_hash::{DynamicHash, ToOpEdge};
pub use expression::{
    functional_difference, functional_equality, functional_equality_level, pointer_equality,
    root_pointer, AddExpression, AdditiveEdge, BooleanExpressionMatch, BooleanMatch,
    BooleanMatchResult, EqualityLevel, PcodeOpNode, TermOrder, TraverseNode,
};
pub use flow_block::{
    block_flags, edge_flags, BlockBasic, BlockEdge, BlockKind, BlockType, CaseOrder,
    ConditionData, FlowBlock, GotoData, IfData, MultiGotoData, SwitchData, SwitchJump,
    WhileDoData,
};
pub use func_graph::{FuncGraph, GraphView};
pub use ids::{BlockId, HighId, OpId, VarnodeId};
pub use op_bank::{iop_offset, op_from_iop_offset, ChainIter, OpBlocks, OpList, PcodeOpBank};
pub use op_flags::{op_addl_flags, op_flags as pcode_op_flags, opcode_flags};
pub use op_graph::{IrGraph, IOP_SIZE};
pub use op_view::{BlockView, CoverContext, OpLinks, OpView};
pub use pcode_op::{BlockOps, Chain, NoBlocks, PcodeOp};
pub use piece_node::PieceNode;
pub use union_flow::{
    find_resolve, find_truncation, resolve_in_flow, resolve_truncation, score_single_component,
};
pub use union_resolve::{
    CacheOutcome, ProtoFacts, ResolveCache, ResolveEdge, ResolvedUnion, UnionContext,
    UnionResolutionCache,
};
pub use union_score::ScoreUnionFields;
pub use varnode::{addl_flags, varnode_flags, Varnode};
pub use varnode_bank::{DefClass, DefKey, DefPos, LocKey, LocPos, VarnodeBank};
pub use varnode_graph::{
    contiguous_test, copy_shadow, find_contiguous_whole, find_piece_shadow, find_subpiece_shadow,
    partial_copy_shadow,
};
