//! Integer range analysis (`rangeutil.hh/.cc`): [`CircleRange`], and the value-set analysis built
//! on it ([`ValueSet`], [`ValueSetRead`], [`Widener`], [`ValueSetSolver`]).
//!
//! | module | contents |
//! |---|---|
//! | [`circle_range`] | [`CircleRange`], [`RangeComparison`], [`PullBack`]: pure integer arithmetic on circular intervals with a stride |
//! | [`value_set`] | [`ValueSet`], [`ValueSetRead`], [`Partition`], [`Widener`], [`WidenerFull`], [`WidenerNone`] |
//! | [`solver`] | [`ValueSetSolver`] |
//!
//! Design decisions are recorded in `docs/decompiler-shapes.md` (D22).

pub mod circle_range;
pub mod solver;
pub mod value_set;

#[cfg(test)]
mod circle_range_tests;
#[cfg(test)]
mod solver_tests;

pub use circle_range::{CircleRange, PullBack, RangeComparison};
pub use solver::ValueSetSolver;
pub use value_set::{
    Equation, Partition, ValueSet, ValueSetRead, Widener, WidenerFull, WidenerNone,
};
