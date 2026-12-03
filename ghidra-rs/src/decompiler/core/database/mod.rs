//! The decompiler's symbol table (`database.hh` / `database.cc`, with `rangemap.hh`).
//!
//! A [`Database`] holds the [`Scope`]s of a program, each scope the [`Symbol`]s that live in it,
//! and each symbol the [`SymbolEntry`]s that say where in memory (or in the data-flow, for
//! dynamic symbols) it is stored and for which code. Lookups go by name, by address with a code
//! use point, by containing range or by closest fit, and walk from a function scope up through
//! namespaces to the global scope.
//!
//! # Layout
//!
//! | module | C++ source | contents |
//! |---|---|---|
//! | [`ids`] | | [`ScopeId`], [`SymbolId`], [`EntryId`], [`FuncId`] |
//! | [`range_map`] | `rangemap.hh` | [`RangeMap`], the interval container behind a scope's address maps |
//! | [`symbol_entry`] | `SymbolEntry`, `EntrySubsort` | [`SymbolEntry`], [`EntrySubsort`] |
//! | [`symbol`] | `Symbol`, `FunctionSymbol`, `EquateSymbol`, `UnionFacetSymbol`, `LabSymbol`, `ExternRefSymbol` | [`Symbol`], [`SymbolKind`], the `category` and `dispflags` constants |
//! | [`scope`] | `Scope`, `ScopeInternal` (the data) | [`Scope`], [`ScopeBacking`] |
//! | `db` | `Database` | [`Database`]: scope tree, ownership map, memory properties |
//! | `scope_ops` | `Scope`, `ScopeInternal` (adding, removing, changing) | methods of [`Database`] |
//! | `queries` | `Scope::query*`/`stack*`, `ScopeInternal::find*` | methods of [`Database`], [`ScopeFinding`] |
//! | [`names`] | `buildVariableName`, `makeNameUnique`, ... | methods of [`Database`], [`NameEnv`] |
//! | [`codec`] | `encode`/`decode` of symbols, entries, scopes and the database | [`DbEncodeContext`], [`DbDecodeContext`], [`FunctionEncoder`] |
//!
//! # Shapes
//!
//! See `docs/decompiler-shapes.md` (D11a). In short: scopes, symbols and entries are three
//! arenas owned by the [`Database`] and referred to by `Copy` ids, so that a symbol or entry id
//! stays meaningful to a `Varnode` or `HighVariable` with only the database in hand; the C++
//! scope subclasses are one [`Scope`] with a [`ScopeBacking`] enum; the symbol subclasses are
//! one [`Symbol`] with a [`SymbolKind`] enum.

mod db;
mod local_scope;
mod program_scope;
mod queries;
mod scope_ops;

pub mod codec;
pub mod ids;
pub mod names;
pub mod range_map;
pub mod scope;
pub mod symbol;
pub mod symbol_entry;
pub mod varmap;
pub mod overrides;

#[cfg(test)]
mod program_scope_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod varmap_tests;

pub use codec::{DbDecodeContext, DbEncodeContext, FunctionEncoder, NoFunctions};
pub use db::Database;
pub use local_scope::{
    DynamicRecommend, LocalScope, NameRecommend, RestructureInput, RestructureOutput, TypeRecommend,
    ATTRIB_LOCK, ATTRIB_MAIN,
};
pub use ids::{EntryId, FuncId, ScopeId, SymbolId, ATTRIB_INDIRECTSTORAGE, ATTRIB_SCOPEIDBYNAME};
pub use names::{NameEnv, VarnodeNameInfo};
pub use queries::ScopeFinding;
pub use range_map::{LineType, RangeMap, Subsort};
pub use program_scope::{GhidraEnv, ProgramScope};
pub use scope::{EntryMap, NameTree, Scope, ScopeBacking};
pub use symbol::{category, dispflags, Symbol, SymbolKind, SYMBOL_ID_BASE};
pub use symbol_entry::{EntryKind, EntrySubsort, SymbolEntry};
pub use varmap::{
    find_spacebase_input, range_hint_flags, AddBase, AliasChecker, GuardView, LocalLayout, MapState, RangeHint,
    RangeType,
};
pub use overrides::{Override, OverrideDecodeEnv, PcodeOverride};
