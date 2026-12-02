//! P-code injection (`pcodeinject.hh/.cc` and the Ghidra-build classes of `inject_ghidra.hh`).
//!
//! | C++ | Rust |
//! |---|---|
//! | `InjectPayload` and its `*Ghidra` subclasses | [`InjectPayload`] with an [`InjectKind`] |
//! | `InjectParameter` | [`InjectParameter`] |
//! | `InjectContext` | [`InjectContext`] |
//! | `PcodeInjectLibrary`, `PcodeInjectLibraryGhidra` | [`PcodeInjectLibrary`] |
//! | `ExecutablePcode` | the [`InjectKind::ExecutablePcode`] payloads, run by [`PcodeInjectLibrary::evaluate`] |
//!
//! The p-code of a payload is the program's: [`PcodeInjectLibrary::inject`] asks
//! [`DecompilerProgram::inject_pcode`](super::arch::DecompilerProgram::inject_pcode). Design
//! decisions are in `docs/decompiler-shapes.md`, D15a.

mod context;
mod library;
mod payload;

#[cfg(test)]
mod tests;

pub use context::InjectContext;
pub use library::{ExecutableEnv, PcodeInjectLibrary};
pub use payload::{InjectKind, InjectParameter, InjectPayload};
