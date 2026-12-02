//! The simplification rules of `ruleaction.cc`, in batches (task D19). Each batch registers its
//! rule classes with the [`ActionDatabase`](super::action::ActionDatabase) through its own
//! `register_batch_*` function.

pub mod batch_a;

pub use batch_a::register_batch_a;
