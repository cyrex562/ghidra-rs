//! The action framework (`action.hh/.cc`, plus the structure of `ActionDatabase::universalAction` and
//! `buildDefaultGroups` from `coreaction.cc`).
//!
//! An [`Action`] is a transformation applied to a [`Funcdata`](super::funcdata::Funcdata): a leaf
//! ([`ActionLeaf`], implemented by D18-D21), a group, a restart group, or a pool of [`Rule`]s that is
//! offered every op. [`ActionDatabase`] holds the grouplists and derives *root* actions from the
//! universal tree ([`universal_spec`]) by group filter, instead of C++'s `clone()`.
//!
//! The design is recorded in `docs/decompiler-shapes.md`, section D17.

mod base;
mod database;
mod spec;
mod tree;
mod universal;

#[cfg(test)]
mod tests;

pub use base::{
    breakpoint, flags, rule_type, status, ActionBase, ActionControl, ActionError, ActionLeaf, ActionResult, Rule,
    RuleBase,
};
pub use database::{
    ActionCtor, ActionDatabase, ActionDbError, ActionGroupList, ArchFacts, BuildCtx, RuleCtor, UNIVERSAL_NAME,
};
pub use spec::{GroupSpec, LeafSpec, PoolSpec, RuleSpec, SpecNode};
pub use tree::{perform_guarded, Action, ActionKind, GroupState, PoolState, RestartState};
pub use universal::{universal_spec, DEFAULT_GROUPS};
