//! The decompiler's view of the program it analyses, and the [`Architecture`] built from it.
//!
//! In C++ the decompiler talks to Ghidra through `ArchitectureGhidra`, a callback protocol over
//! a pipe (`ghidra_arch`, `ghidra_translate`, `ghidra_context`, `loadimage_ghidra`). Here the
//! callbacks are the [`DecompilerProgram`] trait, called directly:
//!
//! | C++ | Rust |
//! |---|---|
//! | `ArchitectureGhidra::getBytes`, `LoadImageGhidra` | [`DecompilerProgram::load_fill`], [`ProgramLoadImage`] |
//! | `getPcode`, `GhidraTranslate::oneInstruction` | [`DecompilerProgram::instruction_pcode`] |
//! | `getRegister`, `getRegisterName`, `getUserOpName` | [`RegisterLookup`](super::RegisterLookup) (supertrait), [`DecompilerProgram::user_op_name`] |
//! | `getTrackedRegisters`, `ContextGhidra` | [`DecompilerProgram::tracked_registers`], [`ContextGhidra`] |
//! | the `<sleigh>`, `<compiler_spec>` documents sent at registration | [`DecompilerProgram::translator_spec`], [`DecompilerProgram::compiler_spec`] |
//! | `Architecture::init` (the parts that need no types, symbols or prototypes yet) | [`Architecture::from_program`] |
//!
//! [`ProgramDbDecompilerProgram`] is the implementation over the crate's `ProgramDB`; it is the
//! only place where the program model's `Address`/`AddressSpace`/`Varnode` are converted to the
//! decompiler's `Address`/`SpaceId`/`VarnodeData`.

mod architecture;
mod context_ghidra;
mod ids;
mod inject_expand;
mod load_image_program;
mod model_spaces;
mod options;
mod program;
mod program_db;
mod symbol_query;
mod xml_program;

pub use architecture::{Architecture, UniqueLayout, SPLIT_ARRAY, SPLIT_POINTER, SPLIT_STRUCT};
pub use ids::ATTRIB_VECTOR_LANE_SIZES;
pub use context_ghidra::ContextGhidra;
pub use load_image_program::ProgramLoadImage;
pub use options::{on_or_off, OptionDatabase};
pub use program::{DecompilerProgram, InstrPcode, InstrPcodeError};
pub use symbol_query::{DataTypeRef, Hole, MappedSymbol, NamespaceNode, ProgramFunction, SymbolBody, SymbolQuery};
pub use program_db::{encode_translator, ProgramDbDecompilerProgram};
pub(crate) use program_db::external_reference_of;
pub(crate) use program_db::describe_with_organization;
pub use xml_program::XmlTestProgram;

#[cfg(test)]
mod comment_tests;
#[cfg(test)]
mod inject_tests;
#[cfg(test)]
mod option_tests;
#[cfg(test)]
mod spec_tests;
#[cfg(test)]
mod tests;
