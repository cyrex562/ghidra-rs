//! The simplification rules of `ruleaction.cc`, in batches (task D19). Each batch registers its
//! rule classes with the [`ActionDatabase`](super::action::ActionDatabase) through its own
//! `register_batch_*` function.

pub mod batch_a;
mod batch_b;
pub(crate) mod batch_c;
mod batch_d;
mod batch_e;

pub use batch_a::register_batch_a;
pub use batch_b::register_batch_b;
pub use batch_c::register_batch_c;
pub use batch_d::register_batch_d;
pub use batch_e::register_batch_e;
