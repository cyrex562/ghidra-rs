//! The `Architecture` options that the actions read (`Architecture::resetDefaultsInternal`).
//!
//! They are fields of [`Architecture`](crate::decompiler::core::arch::Architecture)
//! (`max_implied_ref`, `max_term_duplication`, `analyze_for_loops`, `alias_block_level`,
//! `infer_pointers`, `trim_recurse_max`, ...), set by `arch::OptionDatabase`; the actions read
//! them as `env.arch.<field>()`, as C++ reads `glb-><field>`. This module is intentionally empty.
