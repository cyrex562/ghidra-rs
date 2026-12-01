//! The load image of a Ghidra-hosted program (`loadimage_ghidra.hh/.cc`).

use crate::decompiler::core::address::{Address, RangeList};
use crate::decompiler::core::load_image::{DataUnavailError, LoadImage};

use super::program::DecompilerProgram;

/// The [`LoadImage`] that reads bytes from the program (`LoadImageGhidra`).
///
/// It carries no state of its own beyond the program it asks.
#[derive(Clone, Copy)]
pub struct ProgramLoadImage<'a> {
    program: &'a dyn DecompilerProgram,
}

impl<'a> ProgramLoadImage<'a> {
    /// A load image reading from `program`.
    pub fn new(program: &'a dyn DecompilerProgram) -> Self {
        ProgramLoadImage { program }
    }
}

impl LoadImage for ProgramLoadImage<'_> {
    /// `ghidra_progam`, spelled as in C++.
    fn file_name(&self) -> &str {
        "ghidra_progam"
    }

    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
        self.program.load_fill(buf, addr)
    }

    fn arch_type(&self) -> String {
        "ghidra".to_string()
    }

    /// Does nothing. C++ throws "Cannot adjust GHIDRA virtual memory"; a Ghidra program always
    /// records its true load addresses and nothing calls this.
    fn adjust_vma(&mut self, _adjust: i64) {}

    fn get_readonly(&self, list: &mut RangeList) {
        for r in self.program.readonly_ranges().iter() {
            list.insert_range(r.space, r.first, r.last);
        }
    }
}
