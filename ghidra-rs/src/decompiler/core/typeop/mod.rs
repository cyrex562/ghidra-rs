//! Data-type and behavior information associated with each p-code op-code (`typeop.hh` /
//! `typeop.cc`), and the IR-reading half of `cast.cc`.
//!
//! One [`TypeOp`] per op-code holds the display symbol, the static op properties, the
//! [`OpBehavior`](crate::decompiler::core::op_behavior::OpBehavior) that emulates it, and the rules
//! for the data-types of its inputs and output: [`TypeOp::get_output_local`],
//! [`TypeOp::get_input_local`], [`TypeOp::get_output_token`], [`TypeOp::get_input_cast`] and
//! [`TypeOp::propagate_type`]. [`TypeOpTable`] is the `vector<TypeOp *>` that
//! `TypeOp::registerInstructions` builds.
//!
//! The methods that look at an op take a [`TypeOpContext`], the things a C++ `PcodeOp *` reaches
//! (varnodes, the data-type factory, the function's prototype data); `Funcdata` implements it.
//!
//! # Layout
//!
//! | module | contents |
//! |---|---|
//! | [`type_op`] | [`TypeOp`], [`TypeOpClass`], [`TypeOpTable`], [`typeop_flags`], registration |
//! | [`context`] | [`TypeOpContext`], [`CallParam`], [`CPoolInfo`] |
//! | `local` | `getOutputLocal`, `getInputLocal`, `getOutputToken`, `getInputCast` |
//! | `propagate` | `propagateType` and the static propagation helpers |
//! | `print` | `getOperatorName`, `printRaw` |
//! | `cast_ops` | `impl CastStrategy`: integer promotion, `markExplicit*` |
//!
//! Design decisions are in `docs/decompiler-shapes.md` (D6b). `push` (emitting through a
//! `PrintLanguage`) belongs to the C-output port.

mod cast_ops;
pub mod context;
mod local;
mod print;
mod propagate;
pub mod type_op;

#[cfg(test)]
mod tests;

pub use context::{CPoolInfo, CPoolTag, CallParam, TypeOpContext};
pub use type_op::{typeop_flags, TypeOp, TypeOpClass, TypeOpTable};
