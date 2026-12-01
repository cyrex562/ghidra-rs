//! P-code emulation support (`memstate.hh/.cc`, `emulate.hh/.cc`, `emulateutil.hh/.cc`, and the
//! `EmulateFunction` / `LoadTable` pair that `jumptable.hh/.cc` builds on them).
//!
//! # Layout
//!
//! | module | C++ source | contents |
//! |---|---|---|
//! | [`memstate`] | `memstate.hh/.cc` | [`MemoryBank`] (image / page overlay / hash overlay), [`MemoryState`] |
//! | [`emulate`] | `emulate.hh/.cc` (`Emulate` only) | [`Emulate`], [`EmulateError`] |
//! | [`emulate_util`] | `emulateutil.hh/.cc` | [`EmulatePcodeOp`], [`PcodeOpCore`], [`EmulateSnippet`] |
//! | [`emulate_function`] | `jumptable.hh/.cc` (`EmulateFunction`, `LoadTable`) | [`EmulateFunction`], [`LoadTable`] |
//!
//! `BreakTable`, `BreakCallBack`, `EmulateMemory` and `PcodeEmitCache` of `emulate.hh` are not
//! ported: nothing in the decompiler proper uses them (they serve the stand-alone emulator).
//!
//! Design decisions are recorded in `docs/decompiler-shapes.md` (D23).

pub mod emulate;
pub mod emulate_function;
pub mod emulate_util;
pub mod memstate;

#[cfg(test)]
mod tests;

pub use emulate::{Emulate, EmulateError, EmulateResult};
pub use emulate_function::{EmulateFunction, LoadTable};
pub use emulate_util::{EmulatePcodeOp, EmulateSnippet, PcodeOpCore, PcodeOpEnv, SegmentOps};
pub use memstate::{MemoryBank, MemoryState};
