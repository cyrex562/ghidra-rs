//! The `Architecture` options that the actions read (`Architecture::resetDefaultsInternal`).
//!
//! The Rust `Architecture` does not carry the option database yet, so the actions read the C++
//! defaults from here, as `ActionRestructureVarnode` does for `alias_block_level`.

/// `Architecture::max_implied_ref`: the most reads a varnode may have and still be an implied
/// expression ("2 is best, in specific cases a higher number might be good").
pub(super) const MAX_IMPLIED_REF: i32 = 2;

/// `Architecture::max_term_duplication`: the most terms an expression may have and still be
/// duplicated into every use.
pub(super) const MAX_TERM_DUPLICATION: i32 = 2;

/// `Architecture::analyze_for_loops`: should `for` loops be recognized?
pub(super) const ANALYZE_FOR_LOOPS: bool = true;
