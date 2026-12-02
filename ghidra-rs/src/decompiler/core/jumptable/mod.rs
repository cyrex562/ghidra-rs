//! Jump-table (switch) recovery: the models and the `JumpTable` (`jumptable.hh/.cc`).
//!
//! A [`JumpTable`] is attached to a `BRANCHIND` and maps the values of a switch variable to
//! control-flow targets. It holds a [`JumpModel`], one of five ways the jump table can be
//! implemented in code, which it uses to recover, in stages, the address table, the normalized
//! switch variable, the case labels and the guards to fold away.
//!
//! `EmulateFunction` and `LoadTable` of the same C++ file are in
//! [`emulate`](crate::decompiler::core::emulate) (D23). The `Funcdata` side (the list of tables,
//! `recoverJumpTable`, `stageJumpTable`, ...) is in
//! [`funcdata`](crate::decompiler::core::funcdata).
//!
//! | module | C++ |
//! |---|---|
//! | `values` | `JumpValues`, `JumpValuesRange`, `JumpValuesRangeDefault` |
//! | `path_meld` | `PathMeld` |
//! | `guard` | `GuardRecord` |
//! | `basic` | `JumpBasic` |
//! | `basic2` | `JumpBasic2` |
//! | `override_model` | `JumpBasicOverride` |
//! | `assisted` | `JumpAssisted` |
//! | `model` | `JumpModel`, `JumpModelTrivial` |
//! | `table` | `JumpTable`, `IndexPair`, the `<jumptable>` and `<loadtable>` elements |
//! | `error` | `JumptableThunkError` and `LowlevelError` |
//!
//! See `docs/decompiler-shapes.md` (D24a) for the shape decisions.

mod assisted;
mod basic;
mod basic2;
mod error;
mod guard;
mod model;
mod override_model;
mod path_meld;
mod table;
mod values;

#[cfg(test)]
mod tests;

pub use crate::decompiler::core::flow::RecoveryMode;
pub use assisted::JumpAssisted;
pub use basic::JumpBasic;
pub use basic2::JumpBasic2;
pub use error::{JumpError, JumpResult};
pub use guard::GuardRecord;
pub use model::{JumpModel, JumpModelTrivial};
pub use override_model::JumpBasicOverride;
pub use path_meld::PathMeld;
pub use table::{decode_load_table, encode_load_table, IndexPair, JumpTable};
pub use values::{JumpValues, JumpValuesRange, JumpValuesRangeDefault, NO_LABEL};
