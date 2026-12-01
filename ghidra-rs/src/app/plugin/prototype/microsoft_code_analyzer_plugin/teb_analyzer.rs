//! Port of `ghidra.app.plugin.prototype.MicrosoftCodeAnalyzerPlugin.TEBAnalyzer` ("Windows x86
//! Thread Environment Block (TEB) Analyzer"): creates and marks up a Thread Environment Block for
//! a Visual Studio or Clang PE and points the `FS`/`GS` segment base at it.
//!
//! The analyzer's two options are registered as Java registers them, except that the Windows
//! version is a string option holding the version's display name (an enum option cannot be read
//! through `dyn Options`).

use crate::app::plugin::prototype::microsoft_code_analyzer_plugin::pe_util;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::datatype::microsoft::thread_environment_block::{
    ThreadEnvironmentBlock, WinVersion, BLOCK_NAME,
};
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// Port of `TEBAnalyzer`.
pub struct TebAnalyzer {
    base: AbstractAnalyzerBase,
    teb_address_string: String,
    win_version: WinVersion,
}

impl TebAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Windows x86 Thread Environment Block (TEB) Analyzer";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str =
        "Create and mark up a Thread Environment Block. Set FS or GS segments to point to it.";
    /// `ADDRESS_OPTION_NAME`.
    pub const ADDRESS_OPTION_NAME: &'static str = "Starting Address of the TEB";
    const ADDRESS_OPTION_DESCRIPTION: &'static str =
        "Address in RAM where TEB is located (must not be mapped to another block)";
    /// `VERSION_OPTION_NAME`.
    pub const VERSION_OPTION_NAME: &'static str = "Windows OS Version";
    const VERSION_OPTION_DESCRIPTION: &'static str =
        "Version of the TEB fields to lay down. Many common fields persist across multiple OS versions.";

    /// `TEBAnalyzer()`: a byte analyzer two steps after `FORMAT_ANALYSIS`, on by default.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_priority(AnalysisPriority::format_analysis().after().after());
        base.set_default_enablement(true);
        TebAnalyzer { base, teb_address_string: String::new(), win_version: WinVersion::Win7 }
    }

    /// Port of `findBlockLocation`: the default TEB address, or, when memory is mapped there, the
    /// address just past the last block of the default space.
    fn find_block_location(program: &dyn Program, is_64_bit: bool, block_size: i32) -> Option<Address> {
        let offset: i64 = if is_64_bit { 0xff_0000_0000 } else { 0xffdf_f000 };
        let space = ThreadEnvironmentBlock::default_space(program)?;
        let mut start = Address::new(space, offset);
        let end = start.add(i64::from(block_size) - 1).ok()?;
        let memory = program.get_memory()?;
        let blocks = memory.get_blocks();
        let intersects = blocks.iter().any(|b| b.get_start() <= end && start <= b.get_end());
        if !intersects {
            return Some(start);
        }
        for block in &blocks {
            let block_end = block.get_end();
            if block_end.space() != start.space() {
                continue;
            }
            if start < block_end {
                start = block_end;
            }
        }
        start.add(1).ok()
    }

    /// Port of `setTEBAddress`.
    fn set_teb_address(&self, program: &dyn Program, teb: &mut ThreadEnvironmentBlock) {
        // an empty or malformed option is offset 0
        let offset = i64::from_str_radix(self.teb_address_string.trim(), 16).unwrap_or(0);
        let address = if offset == 0 {
            Self::find_block_location(program, teb.is_64(), teb.get_block_size())
        } else {
            ThreadEnvironmentBlock::default_space(program).map(|space| Address::new(space, offset))
        };
        if let Some(address) = address {
            teb.set_address(address);
        }
    }
}

impl Default for TebAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for TebAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        if !program.get_language_id().starts_with("x86") {
            return false;
        }
        pe_util::is_visual_studio_or_clang_pe(program)
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        _set: &dyn AddressSetView,
        _monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        if !program.has_exclusive_access() {
            log.append_msg(
                "WARNING: Unable to perform Thread Environment Block (TEB) analysis - exclusive checkout required",
            );
            return Ok(false);
        }
        if program.get_memory().and_then(|m| m.get_block_by_name(BLOCK_NAME)).is_some() {
            return Ok(true);
        }

        let mut teb = ThreadEnvironmentBlock::new(program, self.win_version);
        self.set_teb_address(program, &mut teb);
        match teb.create_blocks_and_symbols(program) {
            Ok(()) => {
                teb.set_register_value(program);
                Ok(true)
            }
            Err(e) => {
                log.append_msg("Failed to create the Thread Environment Block (TEB) - see console log");
                Msg::error("TEBAnalyzer", &format!("Failed to create the Thread Environment Block (TEB): {e}"));
                Ok(false)
            }
        }
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::ADDRESS_OPTION_NAME,
            Box::new(self.teb_address_string.clone()),
            None,
            Self::ADDRESS_OPTION_DESCRIPTION,
        );
        options.register_option(
            Self::VERSION_OPTION_NAME,
            Box::new(self.win_version.display_name().to_string()),
            None,
            Self::VERSION_OPTION_DESCRIPTION,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.teb_address_string = options.get_string(Self::ADDRESS_OPTION_NAME, &self.teb_address_string);
        let version = options.get_string(Self::VERSION_OPTION_NAME, self.win_version.display_name());
        self.win_version = WinVersion::from_display_name(&version).unwrap_or(self.win_version);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_analyzer_is_named_and_defaults_as_java() {
        let analyzer = TebAnalyzer::new();
        assert_eq!(analyzer.base().get_name(), "Windows x86 Thread Environment Block (TEB) Analyzer");
        assert_eq!(analyzer.win_version, WinVersion::Win7);
        assert!(analyzer.teb_address_string.is_empty());
    }

    /// `Program.getRegister(String)` is the language's register of that name, so the TEB
    /// analyzer finds `GS_OFFSET` (64 bit) and `FS_OFFSET` (32 bit) through the program.
    #[test]
    fn the_program_finds_the_segment_offset_registers_by_name() {
        use crate::app::plugin::core::analysis::test_support::x86_program;
        let Some(db) = x86_program("the_program_finds_the_segment_offset_registers_by_name", &[]) else { return };
        let gs = Program::get_register(&db, "GS_OFFSET").expect("the x86-64 language has GS_OFFSET");
        assert_eq!(gs.name(), "GS_OFFSET");
        assert_eq!(Program::get_register(&db, "RAX").map(|r| r.name().to_string()).as_deref(), Some("RAX"));
        assert!(Program::get_register(&db, "NO_SUCH_REGISTER").is_none());
    }
}
