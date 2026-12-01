//! Function prototype models: how parameters and return values are stored (`fspec.hh/.cc`, the
//! first half, and `modelrules.hh/.cc`).
//!
//! # Layout
//!
//! | module | C++ | contents |
//! |---|---|---|
//! | [`param_entry`] | `ParamEntry`, `ParamEntryRange` | [`ParamEntry`], [`ParamEntryResolver`] |
//! | [`param_active`] | `ParamTrial`, `ParamActive` | [`ParamTrial`], [`ParamActive`] |
//! | [`effect`] | `EffectRecord` | [`EffectRecord`], [`EffectKind`] |
//! | [`pieces`] | `ParameterPieces`, `PrototypePieces` | [`ParameterPieces`], [`PrototypePieces`], [`AssignContext`] |
//! | [`primitives`] | `PrimitiveExtractor` | [`PrimitiveExtractor`] |
//! | [`model_rule`] | `modelrules.hh/.cc` | [`ModelRule`], [`DatatypeFilter`], [`QualifierFilter`], [`AssignAction`] |
//! | [`param_list`] | `ParamList` and its subclasses | [`ParamList`], [`ListKind`] |
//! | [`proto_model`] | `ProtoModel`, `ProtoModelMerged`, `UnknownProtoModel`, `ScoreProtoModel` | [`ProtoModel`], [`ModelId`] |
//!
//! Not part of this port yet: `FuncProto`, `FuncCallSpecs`, `ProtoParameter`, `ProtoStore`
//! (task D10).
//!
//! # Ownership
//!
//! The architecture owns the models in a vector; a model is named by its `Copy` [`ModelId`].
//! A trial refers to the list entry it matched by index. Nothing here holds a reference to the
//! architecture: methods that need address spaces take an
//! [`AddrSpaceManager`](super::AddrSpaceManager), those that build join addresses or pointer
//! types take an [`AssignContext`].

mod effect;
mod model_rule;
mod param_active;
mod param_entry;
mod param_list;
mod pieces;
mod primitives;
mod proto_model;

pub use effect::{EffectKind, EffectRecord};
pub use model_rule::{
    AssignAction, ConsumeExtra, ConsumeRemaining, DatatypeFilter, ExtraStack, ModelRule, MultiMemberAssign,
    MultiSlotAssign, MultiSlotDualAssign, QualifierFilter, SizeRestrictedFilter,
};
pub use param_active::{trial_flags, ParamActive, ParamTrial};
pub use param_entry::{entry_flags, Containment, ParamEntry, ParamEntryRange, ParamEntryResolver, SlotAddress};
pub use param_list::{ListKind, ParamList};
pub use pieces::{piece_flags, AssignContext, AssignResponse, ParameterPieces, PrototypePieces};
pub use primitives::{Primitive, PrimitiveExtractor};
pub use proto_model::{ModelId, ModelKind, ProtoModel, ScoreProtoModel, EXTRAPOP_UNKNOWN};

#[cfg(test)]
mod tests;
