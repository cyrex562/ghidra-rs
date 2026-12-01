//! Port of `ghidra.app.plugin.prototype.MicrosoftCodeAnalyzerPlugin.PEUtil`: the program checks
//! the Microsoft code analyzers share.
//!
//! `PEUtil.canAnalyze` (a PE, or a raw binary whose bytes start with a DOS and NT header) is not
//! ported: its binary-loader branch reads the program's bytes through `MemoryByteProvider` and
//! `DOSHeader`, which no analyzer here needs yet.

use crate::app::util::opinion::pe_loader::{CompilerEnum, PE_NAME};
use crate::program::model::listing::Program;

/// Port of `PEUtil.isVisualStudioOrClangPe`: the program was loaded by the PE loader and its
/// compiler is Visual Studio or Clang.
pub fn is_visual_studio_or_clang_pe(program: &dyn Program) -> bool {
    if program.get_executable_format() != PE_NAME {
        return false;
    }
    let compiler = program.get_compiler();
    [CompilerEnum::VisualStudio, CompilerEnum::Clang].iter().any(|c| c.label().is_some_and(|label| label == compiler))
}
