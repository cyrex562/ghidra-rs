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
//! | [`proto_env`] | (the architecture and scope pointers of the classes below) | [`ProtoEnv`], [`ProtoEnvMut`], [`ParamEnv`], [`StoreEnv`] |
//! | [`proto_param`] | `ProtoParameter`, `ParameterBasic`, `ParameterSymbol` | [`ParameterBasic`], [`ParameterSymbol`], [`ProtoParameter`] |
//! | [`proto_store`] | `ProtoStore`, `ProtoStoreInternal`, `ProtoStoreSymbol` | [`ProtoStore`] |
//! | [`func_proto`] | `FuncProto` | [`FuncProto`], [`proto_flags`] |
//! | [`call_specs`] | `FuncCallSpecs`, `FspecSpace` printing and encoding | [`FuncCallSpecs`], [`CallSpecId`] |
//!
//! The parts of `FuncProto` and `FuncCallSpecs` that need a function's ops and varnodes are
//! left for the `Funcdata` port (tasks D13/D14); the list is in `docs/decompiler-shapes.md` (D10).
//!
//! # Ownership
//!
//! The architecture owns the models in a vector; a model is named by its `Copy` [`ModelId`].
//! A trial refers to the list entry it matched by index. Nothing here holds a reference to the
//! architecture: methods that need address spaces take an
//! [`AddrSpaceManager`](super::AddrSpaceManager), those that build join addresses or pointer
//! types take an [`AssignContext`].

mod call_specs;
mod call_trials;
mod effect;
mod func_proto;
mod model_rule;
mod param_active;
mod param_entry;
mod param_list;
mod pieces;
mod primitives;
mod proto_env;
pub mod proto_ids;
mod proto_model;
mod proto_param;
mod proto_store;

pub use call_specs::{
    call_spec_from_fspec_offset, fspec_encode_attributes, fspec_offset, fspec_print_raw, CalleeInfo, CallSpecId,
    FuncCallSpecs, OFFSET_UNKNOWN,
};
pub use effect::{EffectKind, EffectRecord};
pub use func_proto::{proto_flags, CallFixupLibrary, FuncProto, OutputTrial};
pub use model_rule::{
    AssignAction, ConsumeExtra, ConsumeRemaining, DatatypeFilter, ExtraStack, ModelRule, MultiMemberAssign,
    MultiSlotAssign, MultiSlotDualAssign, QualifierFilter, SizeRestrictedFilter,
};
pub use param_active::{trial_flags, ParamActive, ParamTrial};
pub use param_entry::{entry_flags, Containment, ParamEntry, ParamEntryRange, ParamEntryResolver, SlotAddress};
pub use param_list::{ListKind, ParamList};
pub use pieces::{piece_flags, AssignContext, AssignResponse, ParameterPieces, PrototypePieces};
pub use primitives::{Primitive, PrimitiveExtractor};
pub use proto_env::{ParamEnv, ProtoEnv, ProtoEnvMut, StoreEnv};
pub use proto_model::{ModelId, ModelKind, ProtoModel, ScoreProtoModel, EXTRAPOP_UNKNOWN};
pub use proto_param::{ParameterBasic, ParameterSymbol, ProtoParameter, ProtoParameterMut};
pub use proto_store::{ProtoStore, ProtoStoreInternal, ProtoStoreSymbol};

#[cfg(test)]
pub(crate) mod tests;
