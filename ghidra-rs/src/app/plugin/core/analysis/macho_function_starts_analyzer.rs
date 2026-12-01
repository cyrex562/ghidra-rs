//! Port of `ghidra.app.plugin.core.analysis.MachoFunctionStartsAnalyzer` ("Mach-O Function
//! Starts"): an analyzer that creates functions at the addresses defined by the Mach-O
//! `LC_FUNCTION_STARTS` load command.
//!
//! NOTE: It's been observed that not all reported function starts are indeed real functions, so
//! this analyzer runs with a lower priority so it doesn't create functions where it shouldn't
//! (like on a switch table that Ghidra discovers in an early stage of analysis).
//!
//! # Not ported
//!
//! * The DYLD cache path (`analyzeDyldCacheFunctionStarts`): the DYLD cache loader's
//!   `SplitDyldCache` is not wired to the program database.
//! * The `Bookmark ...` options are registered and read, but no bookmark is placed: `ProgramDB`
//!   has no bookmark manager yet.
//! * `monitor`'s `analysisMgr.codeDefined(...)`: the program's store records the code the
//!   disassembler creates, and the manager reads that journal (as for
//!   [`EntryPointAnalyzer`](crate::app::plugin::core::disassembler::entry_point_analyzer::EntryPointAnalyzer)).
//! * Java reads the Mach-O header from a `FileBytesProvider` over the program's file bytes; the
//!   original bytes of the first file-bytes entry are copied into a byte-array provider here.

use std::rc::Rc;

use crate::app::cmd::function::create_function_cmd::CreateFunctionCmd;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
use crate::app::util::bin::byte_provider::ByteProvider;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::opinion::macho_loader::MACH_O_NAME;
use crate::app::util::pseudo_disassembler::PseudoDisassembler;
use crate::format::macho::commands::function_starts_command::FunctionStartsCommand;
use crate::format::macho::commands::segment_names;
use crate::format::macho::mach_header::MachHeader;
use crate::framework::options::Options;
use crate::program::database::mem::file_bytes::FileBytes;
use crate::program::database::program_db::ProgramDB;
use crate::program::disassemble::disassembler::Disassembler;
use crate::program::model::address::{AddressSet, AddressSetView};
use crate::program::model::address::factory::AddressFactory;
use crate::program::model::listing::code_unit::CodeUnit;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;
use std::sync::Arc;

/// The analyzer. Port of `MachoFunctionStartsAnalyzer`.
pub struct MachoFunctionStartsAnalyzer {
    base: AbstractAnalyzerBase,
    create_bookmarks_new: bool,
    create_bookmarks_failed: bool,
    create_bookmarks_skipped: bool,
    use_pseudo_disassembler: bool,
}

impl MachoFunctionStartsAnalyzer {
    /// `MachoFunctionStartsAnalyzer.NAME`.
    pub const NAME: &'static str = "Mach-O Function Starts";
    /// `MachoFunctionStartsAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str =
        "An analyzer for discovering functions via the Mach-O LC_FUNCTION_STARTS load command";

    const OPTION_NAME_BOOKMARKS_NEW: &'static str = "Bookmark new functions";
    const OPTION_DESC_BOOKMARKS_NEW: &'static str =
        "Create a bookmark for each function sucessfully created by this analyzer";
    const OPTION_DEFAULT_BOOKMARKS_NEW: bool = false;

    const OPTION_NAME_BOOKMARKS_FAILED: &'static str = "Bookmark failed functions";
    const OPTION_DESC_BOOKMARKS_FAILED: &'static str =
        "Create a bookmark for each function that this analyzer failed to create";
    const OPTION_DEFAULT_BOOKMARKS_FAILED: bool = false;

    const OPTION_NAME_BOOKMARKS_SKIPPED: &'static str = "Bookmark skipped functions";
    const OPTION_DESC_BOOKMARKS_SKIPPED: &'static str =
        "Create a bookmark for each function that this analyzer skipped";
    const OPTION_DEFAULT_BOOKMARKS_SKIPPED: bool = false;

    const OPTION_NAME_USE_PSEUDO: &'static str = "Use PseudoDisassembler";
    const OPTION_DESC_USE_PSEUDO: &'static str =
        "Use the PseudoDisassembler to evaluate function start addresses (disable to troubleshoot)";
    const OPTION_DEFAULT_USE_PSEUDO: bool = true;

    /// `MachoFunctionStartsAnalyzer()`: a byte analyzer enabled by default, running after
    /// `FUNCTION_ID_ANALYSIS`.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_default_enablement(true);

        // Some function starts have been observed to not be real functions. This analyzer should
        // run later so it doesn't try to create functions where it shouldn't
        base.set_priority(AnalysisPriority::function_id_analysis().after());
        MachoFunctionStartsAnalyzer {
            base,
            create_bookmarks_new: Self::OPTION_DEFAULT_BOOKMARKS_NEW,
            create_bookmarks_failed: Self::OPTION_DEFAULT_BOOKMARKS_FAILED,
            create_bookmarks_skipped: Self::OPTION_DEFAULT_BOOKMARKS_SKIPPED,
            use_pseudo_disassembler: Self::OPTION_DEFAULT_USE_PSEUDO,
        }
    }

    /// Finds and creates new functions using the `LC_FUNCTION_STARTS` load command of `header`.
    ///
    /// Java: `analyzeFunctionStarts(Program, MachHeader, AddressSetView, TaskMonitor)`.
    fn analyze_function_starts(
        &self,
        program: &ProgramDB,
        header: &MachHeader,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let mut pdis = PseudoDisassembler::new(program);
        let mut dis = Disassembler::get_program_disassembler(program, Arc::new(crate::util::task::DummyMonitor), None);

        // Function start values are offsets from start of text segment
        let Some(text_segment) = header.get_segment(segment_names::TEXT) else { return Ok(()) };

        // Determine which function start addresses need a new function created on them
        let Some(space) = program.get_language().get_address_factory().get_default_address_space() else {
            return Ok(());
        };
        let text_segment_addr = space.address(text_segment.get_vm_address());
        for cmd in header.get_load_commands_of::<FunctionStartsCommand>() {
            let Ok(addrs) = cmd.find_function_start_addrs(&text_segment_addr) else { continue };
            for addr in addrs {
                monitor.check_cancelled()?;
                if !set.contains(&text_segment_addr) {
                    continue;
                }

                // Check for conditions to skip creating a function at the function start address
                let mut skip_message: Option<String> = None;
                let has_existing_data = {
                    let listing = program.get_listing_store();
                    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
                    listing.defined_data_at(&addr).is_some()
                };
                let has_function = program
                    .get_function_store()
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .function_at(&addr)
                    .is_some();
                if has_existing_data {
                    skip_message = Some("Skipped Existing Data".to_owned()); // possible switch data
                } else if has_function {
                    skip_message = Some("Skipped Existing Function".to_owned());
                } else if self.use_pseudo_disassembler {
                    const UDF: &str = "UDF";
                    match pdis.disassemble(&addr) {
                        Ok(Some(instr)) if instr.get_mnemonic_string().eq_ignore_ascii_case(UDF) => {
                            skip_message = Some(format!("Skipped \"{UDF}\" Instruction"));
                        }
                        Ok(_) => {
                            if !pdis.is_valid_subroutine_full(&addr, true, false) {
                                skip_message = Some("Skipped Invalid Subroutine".to_owned());
                            }
                        }
                        Err(e) => skip_message = Some(e.to_string()),
                    }
                }
                if skip_message.is_some() {
                    // createBookmarksSkipped: no bookmark manager yet
                    let _ = self.create_bookmarks_skipped;
                    continue;
                }

                // Disassemble at the function start address
                let _ = dis.disassemble_program_set(program, &AddressSet::from_address(addr.clone()), None, true);

                // Create function at the function start address
                let mut command = CreateFunctionCmd::for_entry(addr.clone());
                if command.apply(program, monitor) {
                    let _ = self.create_bookmarks_new; // "New Function" bookmark
                } else {
                    let _ = self.create_bookmarks_failed; // "Failed Function" bookmark
                }
            }
        }
        Ok(())
    }

    /// The Mach-O header of the program's original file bytes.
    fn header_of(program: &ProgramDB) -> Option<MachHeader> {
        let memory = program.get_memory();
        let file_bytes = memory.read().unwrap_or_else(|p| p.into_inner()).get_all_file_bytes();
        let first: &Arc<dyn FileBytes> = file_bytes.first()?;
        let mut bytes = vec![0u8; first.get_size().max(0) as usize];
        let read = first.get_original_bytes(0, &mut bytes).ok()?;
        bytes.truncate(read);
        let provider: Rc<dyn ByteProvider> = Rc::new(ByteArrayProvider::new(bytes));
        let mut header = MachHeader::new(provider).ok()?;
        header.parse().ok()?;
        Some(header)
    }
}

impl Default for MachoFunctionStartsAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for MachoFunctionStartsAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        program.get_executable_format() == MACH_O_NAME
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_BOOKMARKS_NEW,
            Box::new(Self::OPTION_DEFAULT_BOOKMARKS_NEW),
            None,
            Self::OPTION_DESC_BOOKMARKS_NEW,
        );
        options.register_option(
            Self::OPTION_NAME_BOOKMARKS_FAILED,
            Box::new(Self::OPTION_DEFAULT_BOOKMARKS_FAILED),
            None,
            Self::OPTION_DESC_BOOKMARKS_FAILED,
        );
        options.register_option(
            Self::OPTION_NAME_BOOKMARKS_SKIPPED,
            Box::new(Self::OPTION_DEFAULT_BOOKMARKS_SKIPPED),
            None,
            Self::OPTION_DESC_BOOKMARKS_SKIPPED,
        );
        options.register_option(
            Self::OPTION_NAME_USE_PSEUDO,
            Box::new(Self::OPTION_DEFAULT_USE_PSEUDO),
            None,
            Self::OPTION_DESC_USE_PSEUDO,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.create_bookmarks_new = options.get_boolean(Self::OPTION_NAME_BOOKMARKS_NEW, Self::OPTION_DEFAULT_BOOKMARKS_NEW);
        self.create_bookmarks_failed =
            options.get_boolean(Self::OPTION_NAME_BOOKMARKS_FAILED, Self::OPTION_DEFAULT_BOOKMARKS_FAILED);
        self.create_bookmarks_skipped =
            options.get_boolean(Self::OPTION_NAME_BOOKMARKS_SKIPPED, Self::OPTION_DEFAULT_BOOKMARKS_SKIPPED);
        self.use_pseudo_disassembler = options.get_boolean(Self::OPTION_NAME_USE_PSEUDO, Self::OPTION_DEFAULT_USE_PSEUDO);
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(program) = program.as_program_db() else { return Ok(false) };
        let Some(header) = Self::header_of(program) else { return Ok(false) };
        match self.analyze_function_starts(program, &header, set, monitor) {
            Ok(()) => Ok(true),
            // Java: `catch (Exception e) { return false; }` -- cancellation included
            Err(_) => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests;
