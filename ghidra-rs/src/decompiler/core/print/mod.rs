//! Port of `prettyprint.hh/.cc`: the emitters that turn the decompiler's token stream into text or
//! mark-up, and the pretty printer that breaks lines.
//!
//! | module | C++ | contents |
//! |---|---|---|
//! | [`emit`] | `Emit`, `EmitNoMarkup` | the [`Emit`] trait, [`SyntaxHighlight`], [`BraceStyle`], [`PendPrint`], [`EmitNoMarkup`] |
//! | [`emit_markup`] | `EmitMarkup` | [`EmitMarkup`], the `<clang_document>` encoder |
//! | [`token_split`] | `TokenSplit` | [`TokenSplit`], the queued token |
//! | [`circular_queue`] | `circularqueue` | [`CircularQueue`] |
//! | [`pretty_print`] | `EmitPrettyPrint` | [`EmitPrettyPrint`] |
//! | [`language`] | `printlanguage.hh/.cc` | [`PrintLanguage`], [`OpToken`], [`Atom`] |
//! | [`printc`] | `printc.hh/.cc` (expressions) | [`PrintC`] |
//!
//! Shape decisions are in `docs/decompiler-shapes.md`, sections C1 and P1.

pub mod circular_queue;
pub mod emit;
pub mod emit_markup;
pub mod language;
pub mod pretty_print;
pub mod printc;
pub mod token_split;

pub use circular_queue::CircularQueue;
pub use emit::{
    BraceStyle, DatatypeRef, Emit, EmitNoMarkup, EmitState, OpRef, PendPrint, PendTicket, SpaceTag,
    SyntaxHighlight, VarnodeRef,
};
pub use emit_markup::EmitMarkup;
pub use pretty_print::EmitPrettyPrint;
pub use language::{Atom, AtomType, NamespaceStrategy, OpToken, PrintLanguage, TokenType};
pub use printc::PrintC;
pub use token_split::{PrintClass, TagType, TokenSplit};

#[cfg(test)]
mod tests;
