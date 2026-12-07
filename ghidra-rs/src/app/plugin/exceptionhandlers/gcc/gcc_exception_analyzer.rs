//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.GccExceptionAnalyzer`.
//!
//! An analyzer for locating and marking up the GCC exception handling information.
//!
//! # Shape
//!
//! The Java class extends `AbstractAnalyzer`, which is nothing but the `Analyzer` interface plus
//! six settable fields (name, description, type, priority, default enablement, one-time support).
//! There is no `AbstractAnalyzer` in this crate and nothing polymorphic about those fields, so
//! [`GccExceptionAnalyzer`] implements [`Analyzer`] directly and answers the inherited getters
//! from its own constants -- the values the Java constructor pushes into the base class.
//!
//! # Divergences from the Java
//!
//! * **`visitedPrograms` is keyed by program name.** Java holds a `Set<Program>`, i.e. an
//!   identity set of live program objects. `added` receives `&mut dyn Program`, which has no
//!   identity a `HashSet` can key on, so the set holds [`Program::get_name`] instead. Two distinct
//!   programs with the same name would be conflated; within one analysis session, which is all
//!   this set spans, they cannot be.
//! * **The `AutoAnalysisManagerListener` is the analyzer itself.** Java builds a lambda over
//!   `visitedPrograms` and registers it with the program's `AutoAnalysisManager` so a finished
//!   session forgets the program. A closure cannot own a mutable borrow of a field of the very
//!   struct that holds it, so the callback is instead
//!   [`impl AutoAnalysisManagerListener<dyn AutoAnalysisManager>`](AutoAnalysisManagerListener)
//!   on [`GccExceptionAnalyzer`]; the manager calls it once the real
//!   [`AutoAnalysisManager`](crate::app::seam_stubs::AutoAnalysisManager) is ported. `added` skips
//!   the registration call itself, because
//!   [`auto_analysis_manager::get_analysis_manager`](crate::app::seam_stubs::auto_analysis_manager::get_analysis_manager)
//!   is an unimplemented placeholder, and panicking there would take the whole analysis pass down
//!   with it.
//! * **The marked-up program is the database program.** The sections create data, references,
//!   labels, comments and functions in a [`ProgramDB`]; a program that is not one (`as_program_db`
//!   answers `None`) has nothing to mark up, and `added` answers `false`.
//! * **`setProtectedLocation` in `disassembleIfNeeded` goes through the program.** The analysis
//!   manager publishes its protected locations on the database program before each analyzer
//!   runs and merges the program's set back afterwards, so the address is added to the program's
//!   set instead of calling the manager.
//! * **`Address.NO_ADDRESS`.** `getCatchParamInfo` compares a type-info address against the
//!   `Address.NO_ADDRESS` sentinel; the ported [`Address`] has no such sentinel (the divergence
//!   [`RegionDescriptor`] documents), so [`TypeInfo::type_info_address`] is `None` there instead.
//! * **`monitor.initialize(max, message)`.** The ported [`TaskMonitor`] splits that overload into
//!   `initialize` + `set_message`, so `handleStandardSections` calls both.
//! * **Errors Java lets escape are logged.** `AddressOutOfBoundsException` is a runtime
//!   exception Java does not catch in the handlers; here it is one of the errors of the section
//!   parsers, and is logged with the others.
//! * **The commented-out ARM support is left commented out.** `hasARMSection` returns a hard
//!   `false` in the Java, with the `ARMExIdxSection`/`ARMExTabSection` checks and
//!   `handleArmSections` commented out pending review; that state is preserved rather than
//!   revived.

use std::collections::HashSet;

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::plugin::core::analysis::AutoAnalysisManagerListener;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::address_to_string;
use crate::app::plugin::exceptionhandlers::gcc::sections::{CieSourceError, DebugFrameSection, EhFrameHeaderSection, EhFrameSection};
use crate::app::plugin::exceptionhandlers::gcc::structures::{ExceptionHandlerFrameException, LSDACallSiteRecord};
use crate::app::plugin::exceptionhandlers::gcc::RegionDescriptor;
use crate::app::seam_stubs::AutoAnalysisManager;
use crate::app::services::{AnalysisPriority, Analyzer, AnalyzerType};
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressRange, AddressSet, AddressSetView};
use crate::program::model::listing::{CommentType, Program};
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::string_utilities::StringUtilities;
use crate::util::task::{DummyMonitor, TaskMonitor};

/// A type info associates the address of a type information record with the filter value that is
/// used to handle a catch action for that type.
///
/// Port of `private class GccExceptionAnalyzer.TypeInfo`. Java's getter pair is dropped in favour
/// of plain fields -- this type is private to the module, and there is nothing to encapsulate.
struct TypeInfo {
    /// The address of the type information record, or `None` for Java's `Address.NO_ADDRESS`.
    type_info_address: Option<Address>,
    /// The action filter value that selects this type.
    action_filter: i32,
}

/// An analyzer for locating and marking up the GCC exception handling information.
///
/// Port of `class GccExceptionAnalyzer extends AbstractAnalyzer`.
pub struct GccExceptionAnalyzer {
    /// Whether try/catch comments should be written into the disassembly listing.
    create_try_catch_comments_enabled: bool,
    /// The programs already marked up by this analyzer, standing in for Java's `Set<Program>`.
    visited_programs: HashSet<String>,
}

impl GccExceptionAnalyzer {
    /// Port of `GccExceptionAnalyzer.NAME`.
    pub const NAME: &'static str = "GCC Exception Handlers";

    /// Port of `GccExceptionAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str =
        "Locates and annotates exception-handling infrastructure installed by the GCC compiler";

    /// Port of `GccExceptionAnalyzer.OPTION_NAME_CREATE_TRY_CATCHS`. Java declares it `protected`;
    /// Rust has no such visibility, and the option name is part of this analyzer's public contract
    /// with the options database, so it is `pub`.
    pub const OPTION_NAME_CREATE_TRY_CATCHS: &'static str = "Create Try Catch Comments";

    /// Port of `GccExceptionAnalyzer.OPTION_DESCRIPTION_CREATE_TRY_CATCHS`.
    const OPTION_DESCRIPTION_CREATE_TRY_CATCHS: &'static str =
        "Selecting this check box causes the analyzer to create comments in the \
         disassembly listing for the try and catch code.";

    /// Port of `GccExceptionAnalyzer.OPTION_DEFAULT_CREATE_TRY_CATCHS_ENABLED`.
    const OPTION_DEFAULT_CREATE_TRY_CATCHS_ENABLED: bool = true;

    /// Creates an analyzer for marking up the GCC exception handling information.
    ///
    /// Port of `GccExceptionAnalyzer()`. The Java constructor's `super(...)` call and its
    /// `setDefaultEnablement`/`setPriority` calls are answered by [`Analyzer::get_name`],
    /// [`Analyzer::get_description`], [`Analyzer::get_analysis_type`],
    /// [`Analyzer::get_default_enablement`] and [`Analyzer::get_priority`] instead of stored
    /// fields.
    pub fn new() -> Self {
        GccExceptionAnalyzer {
            create_try_catch_comments_enabled: Self::OPTION_DEFAULT_CREATE_TRY_CATCHS_ENABLED,
            visited_programs: HashSet::new(),
        }
    }

    /// Port of `getBlock(Program, String)` folded into `hasBlock(Program, String)`: whether the
    /// program has a memory block with exactly this name.
    fn has_block(program: &dyn Program, name: &str) -> bool {
        program
            .get_memory()
            .and_then(|memory| memory.get_block_by_name(name))
            .is_some()
    }

    /// Port of `hasBlockWithPrefix(Program, String)`.
    fn has_block_with_prefix(program: &dyn Program, prefix: &str) -> bool {
        match program.get_memory() {
            Some(memory) => memory
                .get_blocks()
                .iter()
                .any(|block| block.get_name().starts_with(prefix)),
            None => false,
        }
    }

    /// Port of `hasARMSection(Program)`.
    fn has_arm_section(program: &dyn Program) -> bool {
        let _ = program;

        // ARM GCC exception handling support removed pending further review
        false

        //  let has_arm_ex_idx = Self::has_block_with_prefix(program, ARMExIdxSection::EX_IDX_BLOCK_NAME_PREFIX);
        //  let has_arm_ex_tab = Self::has_block_with_prefix(program, ARMExTabSection::EX_TAB_BLOCK_NAME_PREFIX);
        //
        //  has_arm_ex_idx || has_arm_ex_tab
    }

    /// Parses the standard GCC exception handling support sections:
    /// 1) EHFrameHeader (`.eh_frame_hdr`)
    /// 2) EHFrame (`.eh_frame`)
    ///
    /// Port of `handleStandardSections(Program, TaskMonitor, MessageLog)`.
    fn handle_standard_sections(
        &self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<(), CancelledException> {
        let fde_table_count = Self::analyze_eh_frame_header_section(program, monitor, log);
        // If the EHFrameHeader doesn't exist, the fdeTableCount will be 0.

        monitor.check_cancelled()?;

        // If the .eh_frame section exists, build the structures contained within this program
        // section.
        let mut ehframe_section = EhFrameSection::new(monitor, program);
        let regions = match ehframe_section.analyze(fde_table_count) {
            Ok(regions) => regions,
            Err(e) => {
                log.append_msg("Error analyzing GCC exception tables");
                log.append_exception(&e, &[]);
                return Ok(());
            }
        };

        let mut eh_protected = AddressSet::new();
        monitor.initialize(Self::get_call_site_record_count(&regions) as i64);
        monitor.set_message("Marking up Call Site records");
        for region in &regions {
            if let Some(range) = region.get_range() {
                eh_protected.add_range_object(&range);
            }

            if let Some(call_site_table) = region.get_call_site_table() {
                // Process this table's call site records.
                for cs in call_site_table.get_call_site_records() {
                    monitor.increment_progress(1);
                    if let Err(e) = self.process_call_site_record(program, &mut eh_protected, region, cs) {
                        log.append_msg("Error analyzing GCC exception tables");
                        log.append_exception(&e, &[]);
                        return Ok(());
                    }
                }
            }
        }

        Ok(())
    }

    /// Port of `getCallSiteRecordCount(List<RegionDescriptor>)`.
    fn get_call_site_record_count(regions: &[RegionDescriptor]) -> usize {
        regions
            .iter()
            .filter_map(|region| region.get_call_site_table())
            .map(|table| table.get_call_site_records().len())
            .sum()
    }

    /// Port of
    /// `processCallSiteRecord(Program, AddressSet, RegionDescriptor, LSDACallSiteRecord)`.
    ///
    /// # Errors
    /// The error of an action record whose next action is not in the action table (Java's
    /// `IllegalArgumentException`).
    fn process_call_site_record(
        &self,
        program: &ProgramDB,
        eh_protected: &mut AddressSet,
        region: &RegionDescriptor,
        cs: &LSDACallSiteRecord,
    ) -> Result<(), ExceptionHandlerFrameException> {
        let (Some(call_site), Some(lp_addr)) = (cs.get_call_site().cloned(), cs.get_landing_pad().cloned()) else {
            return Ok(());
        };
        eh_protected.add_range_object(&call_site);

        let cs_addr = call_site.min_address().clone();
        let lp_offset = cs.get_landing_pad_offset();

        if lp_offset != 0 {
            eh_protected.add_address(&lp_addr);

            let type_infos = Self::get_type_infos(region, cs)?;

            Self::disassemble_if_needed(program, &cs_addr);
            if self.create_try_catch_comments_enabled {
                Self::mark_start_of_try(program, &call_site, &lp_addr);
                Self::mark_end_of_try(program, &call_site);
            }

            Self::disassemble_if_needed(program, &lp_addr);
            if self.create_try_catch_comments_enabled {
                Self::mark_start_of_catch(program, &cs_addr, &lp_addr, &type_infos);
                Self::mark_end_of_catch(program, &call_site, &lp_addr);
            }
        }
        Ok(())
    }

    /// Port of `getTypeInfos(RegionDescriptor, LSDACallSiteRecord)`.
    fn get_type_infos(region: &RegionDescriptor, cs: &LSDACallSiteRecord) -> Result<Vec<TypeInfo>, ExceptionHandlerFrameException> {
        let mut type_infos = Vec::new();

        // Either table can be absent (Java: null).
        let (Some(action_table), Some(type_table)) = (region.get_action_table(), region.get_type_table()) else {
            return Ok(type_infos); // No action records.
        };

        // If we have a valid offset then get that action record.
        let mut action = action_table.get_action_record_at_offset(cs.get_action_offset());

        while let Some(record) = action {
            let action_filter = record.get_action_type_filter();
            let type_info_address = type_table.get_type_info_address(action_filter).cloned();
            type_infos.push(TypeInfo { type_info_address, action_filter });

            action = action_table.get_next_action(record)?;
        }

        Ok(type_infos)
    }

    /// Port of `shouldDisassemble()`.
    fn should_disassemble() -> bool {
        true
    }

    /// Port of `disassembleIfNeeded(Program, Address)`: `true` when this call disassembled the
    /// address, `false` when it was already code or could not be disassembled.
    fn disassemble_if_needed(program: &ProgramDB, address: &Address) -> bool {
        if !Self::should_disassemble() {
            return false;
        }

        let already_code = program
            .get_listing_store()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .instruction_at(address)
            .is_some();

        // Java: `AutoAnalysisManager.setProtectedLocation(address)`, so that clearing code
        // (ClearFlowAndRepairCmd) leaves call sites and landing pads alone.
        program.set_analysis_protected_locations(
            &program.analysis_protected_locations().union(&AddressSet::from_address(address.clone())),
        );

        if already_code {
            return false; // already disassembled
        }

        let mut cmd = DisassembleCommand::new(address.clone(), None, true);
        if !cmd.apply(program, &DummyMonitor) || cmd.get_disassembled_address_set().is_empty() {
            let message = format!("Failed to disassemble at {}", address_to_string(program, address));
            Msg::error(Self::NAME, &message);
            return false;
        }
        true
    }

    /// The `try {` comment `markStartOfTry` writes.
    fn start_of_try_comment(cs_min_addr: &str, cs_max_addr: &str, lp_addr: &str) -> String {
        format!(
            "try {{ // try from {cs_min_addr} to {cs_max_addr} has its CatchHandler @ {lp_addr}"
        )
    }

    /// The `} // end try` comment `markEndOfTry` writes.
    fn end_of_try_comment(cs_min_addr: &str, cs_max_addr: &str) -> String {
        format!("}} // end try from {cs_min_addr} to {cs_max_addr}")
    }

    /// The `catch(...) { ... }` comment `markStartOfCatch` writes.
    fn start_of_catch_comment(type_string: &str, cs_addr: &str, lp_addr: &str) -> String {
        format!("catch({type_string}) {{ ... }} // from try @ {cs_addr} with catch @ {lp_addr}")
    }

    /// Port of `markStartOfTry(Program, AddressRange, Address)`.
    fn mark_start_of_try(program: &ProgramDB, call_site: &AddressRange, lp_addr: &Address) {
        let cs_min_addr = call_site.min_address().clone();
        let cs_max_addr = call_site.max_address().clone();
        let start_try_comment = Self::start_of_try_comment(
            &address_to_string(program, &cs_min_addr),
            &address_to_string(program, &cs_max_addr),
            &address_to_string(program, lp_addr),
        );
        Self::merge_comment_into(program, &cs_min_addr, CommentType::Pre, &start_try_comment);
    }

    /// Port of `markEndOfTry(Program, AddressRange)`.
    fn mark_end_of_try(program: &ProgramDB, call_site: &AddressRange) {
        let cs_min_addr = call_site.min_address().clone();
        let cs_max_addr = call_site.max_address().clone();
        let Some(comment_addr) = Self::code_unit_min_address(program, &cs_max_addr) else {
            return;
        };

        let end_try_comment = Self::end_of_try_comment(&address_to_string(program, &cs_min_addr), &address_to_string(program, &cs_max_addr));
        Self::merge_comment_into(program, &comment_addr, CommentType::Post, &end_try_comment);
    }

    /// The minimum address of the code unit containing `address` (`getCodeUnitContaining(...)
    /// .getMinAddress()`): the instruction or defined data holding it, or the address itself where
    /// it is in memory with neither (an undefined code unit); `None` outside memory.
    fn code_unit_min_address(program: &ProgramDB, address: &Address) -> Option<Address> {
        if !Program::get_memory(program).is_some_and(|memory| memory.contains(address)) {
            return None;
        }
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        if let Some(id) = listing.instruction_containing(address) {
            return Some(listing.record(id).address().clone());
        }
        if let Some(data) = listing.defined_data_containing(address) {
            return Some(data.address().clone());
        }
        Some(address.clone())
    }

    /// Port of `markStartOfCatch(Program, Address, Address, List<TypeInfo>)`.
    fn mark_start_of_catch(program: &ProgramDB, cs_addr: &Address, lp_addr: &Address, type_infos: &[TypeInfo]) {
        let type_string = type_infos
            .iter()
            .map(|type_info| Self::get_catch_param_info(program, type_info))
            .collect::<Vec<_>>()
            .join(", ");
        let start_catch_comment =
            Self::start_of_catch_comment(&type_string, &address_to_string(program, cs_addr), &address_to_string(program, lp_addr));
        Self::merge_comment_into(program, lp_addr, CommentType::Pre, &start_catch_comment);
    }

    /// The "leave an existing comment alone if it already says this, otherwise merge" step the
    /// three `markStartOf`/`markEndOf` methods share verbatim in the Java.
    fn merge_comment_into(program: &ProgramDB, address: &Address, comment_type: CommentType, comment: &str) {
        let existing_comment = program.get_comment(comment_type, address);
        if existing_comment.as_deref().is_some_and(|existing| existing.contains(comment)) {
            return;
        }
        let merged_comment = existing_comment.unwrap_or_default().merge_strings(comment);
        SetCommentCmd::new(address.clone(), comment_type, Some(&merged_comment)).apply(program);
    }

    /// Port of `getCatchParamInfo(TypeInfo)`.
    fn get_catch_param_info(program: &ProgramDB, a: &TypeInfo) -> String {
        let action_filter = a.action_filter;
        match &a.type_info_address {
            // Java's guard is `actionFilter == 0 || typeInfoAddress == Address.NO_ADDRESS`.
            Some(type_info_address) if action_filter != 0 => {
                format!("type#{action_filter} @ {}", address_to_string(program, type_info_address))
            }
            _ => String::new(),
        }
    }

    /// Port of `markEndOfCatch(Program, AddressRange, Address)`.
    fn mark_end_of_catch(program: &ProgramDB, call_site: &AddressRange, lp_addr: &Address) {
        let _ = (program, call_site, lp_addr);

        // Java does nothing here either: its body is commented out "until we figure out how to
        // determine end of catch" (no way to tell where a catch handler ends that other analysis
        // would not wipe out).
    }

    /// Port of `analyzeEhFrameHeaderSection(Program, TaskMonitor, MessageLog)`.
    fn analyze_eh_frame_header_section(program: &ProgramDB, monitor: &dyn TaskMonitor, log: &mut MessageLog) -> i32 {
        let ehframehdr_section = EhFrameHeaderSection::new(program);
        match ehframehdr_section.analyze(monitor) {
            Ok(fde_table_count) => fde_table_count,
            Err(e) => {
                log.append_msg("Error analyzing GCC EH Frame Header exception table");
                log.append_exception(&e, &[]);
                0
            }
        }
    }

    // Java's `handleArmSections(Program, TaskMonitor, MessageLog)` is commented out, along with
    // the `ARMExIdxSection`/`ARMExTabSection` analysis it ran; see `has_arm_section`.

    /// Port of `handleDebugFrameSection(Program, TaskMonitor, MessageLog)`.
    fn handle_debug_frame_section(
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<(), CancelledException> {
        let mut debug_frame_section = DebugFrameSection::new(monitor, program);
        match debug_frame_section.analyze() {
            Ok(_) => Ok(()),
            Err(CieSourceError::Cancelled(cancelled)) => Err(cancelled),
            Err(e) => {
                log.append_msg("Error analyzing GCC DebugFrame exception tables");
                log.append_exception(&e, &[]);
                Ok(())
            }
        }
    }
}

impl Default for GccExceptionAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl Analyzer for GccExceptionAnalyzer {
    fn get_name(&self) -> String {
        Self::NAME.to_string()
    }

    fn get_analysis_type(&self) -> AnalyzerType {
        AnalyzerType::ByteAnalyzer
    }

    /// `setDefaultEnablement(true)` in the Java constructor.
    fn get_default_enablement(&self, _program: &dyn Program) -> bool {
        true
    }

    /// `AbstractAnalyzer`'s default; this analyzer never calls `setSupportsOneTimeAnalysis`.
    fn supports_one_time_analysis(&self) -> bool {
        false
    }

    fn get_description(&self) -> String {
        Self::DESCRIPTION.to_string()
    }

    /// `setPriority(AnalysisPriority.FORMAT_ANALYSIS.after().after())` in the Java constructor.
    fn get_priority(&self) -> AnalysisPriority {
        AnalysisPriority::format_analysis().after().after()
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        // Java reaches the ID through `program.getCompilerSpec().getCompilerSpecID()`; the ported
        // `Program` exposes it directly.
        let compiler_spec_id = program
            .get_compiler_spec_id()
            .map(|id| id.get_id_as_string().to_string())
            .unwrap_or_default();

        let is_gcc = compiler_spec_id.eq_ignore_ascii_case("gcc");
        let is_default = compiler_spec_id.eq_ignore_ascii_case("default");

        if !is_gcc && !is_default {
            return false;
        }

        let has_eh_frame_header =
            Self::has_block(program, EhFrameHeaderSection::EH_FRAME_HEADER_BLOCK_NAME);

        let has_eh_frame = Self::has_block(program, EhFrameSection::EH_FRAME_BLOCK_NAME);

        let has_debug_frame =
            Self::has_block_with_prefix(program, DebugFrameSection::DEBUG_FRAME_BLOCK_NAME);

        has_eh_frame || has_eh_frame_header || Self::has_arm_section(program) || has_debug_frame
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        _added_location_addresses: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else {
            return Ok(false);
        };
        let program_key = Program::get_name(db);
        if self.visited_programs.contains(&program_key) {
            return Ok(true);
        }

        // Java registers `analysisListener` with this program's AutoAnalysisManager here; see the
        // module docs.

        monitor.set_message("Analyzing GCC exception-handling artifacts");
        monitor.set_indeterminate(true);
        monitor.set_show_progress_value(false);

        self.handle_standard_sections(db, monitor, log)?;

        Self::handle_debug_frame_section(db, monitor, log)?;

        // handle_arm_sections(program, monitor, log);

        self.visited_programs.insert(program_key);
        monitor.set_indeterminate(false);
        monitor.set_show_progress_value(true);

        Ok(true)
    }

    /// `AbstractAnalyzer.removed` returns false; this analyzer does not override it.
    fn removed(
        &mut self,
        _program: &mut dyn Program,
        _set: &dyn AddressSetView,
        _monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        Ok(false)
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_CREATE_TRY_CATCHS,
            Box::new(self.create_try_catch_comments_enabled),
            None,
            Self::OPTION_DESCRIPTION_CREATE_TRY_CATCHS,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.create_try_catch_comments_enabled = options.get_boolean(
            Self::OPTION_NAME_CREATE_TRY_CATCHS,
            self.create_try_catch_comments_enabled,
        );
    }

    /// `AbstractAnalyzer.analysisEnded` is a no-op; this analyzer does not override it. The
    /// per-session cleanup Java performs runs through
    /// [`AutoAnalysisManagerListener::analysis_ended`] instead.
    fn analysis_ended(&mut self, _program: &dyn Program) {}

    /// `AbstractAnalyzer`'s default; this analyzer never calls `setPrototype`.
    fn is_prototype(&self) -> bool {
        false
    }
}

/// Port of the `analysisListener` lambda
/// `(manager, isCancelled) -> visitedPrograms.remove(manager.getProgram())`, which lets a program
/// be marked up again after the analysis session that first visited it ends.
impl AutoAnalysisManagerListener<dyn AutoAnalysisManager> for GccExceptionAnalyzer {
    fn analysis_ended(&mut self, manager: &dyn AutoAnalysisManager, _is_cancelled: bool) {
        let program_key = Program::get_name(manager.get_program().as_ref());
        self.visited_programs.remove(&program_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::AddressSetView as _;
    use crate::app::plugin::core::analysis::test_support::{at, run_added, x86_program, Block, ZR_CIE};
    use crate::framework::model::DomainObject;
    use crate::program::model::symbol::{Reference, Symbol};
    use crate::program::model::address::{AddressSpace, AddressSpaceType};
    use crate::program::model::lang::CompilerSpecID;
    use crate::program::model::mem::{Memory, MemoryAccessException, MemoryBlock};
    use std::sync::Arc;

    fn ram_space() -> Arc<AddressSpace> {
        AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0)
    }

    fn ram_address(offset: i64) -> Address {
        Address::new(ram_space(), offset)
    }

    /// A memory block that only knows its own name -- all `can_analyze` ever asks of one.
    struct NamedBlock {
        name: String,
    }

    impl MemoryBlock for NamedBlock {
        fn get_name(&self) -> &str {
            &self.name
        }
        fn get_start(&self) -> Address {
            ram_address(0)
        }
        fn get_end(&self) -> Address {
            ram_address(0)
        }
        fn get_size(&self) -> u64 {
            0
        }
        fn is_initialized(&self) -> bool {
            true
        }
        fn get_byte(&self, _addr: &Address) -> Result<u8, MemoryAccessException> {
            Err(MemoryAccessException::new("no bytes"))
        }
        fn get_bytes(&self, _addr: &Address, _dest: &mut [u8]) -> usize {
            0
        }
        fn set_bytes(&mut self, _addr: &Address, _source: &[u8]) -> Result<(), MemoryAccessException> {
            Err(MemoryAccessException::new("read-only"))
        }
    }

    struct FakeMemory {
        blocks: Vec<Arc<dyn MemoryBlock>>,
    }

    impl Memory for FakeMemory {
        fn is_big_endian(&self) -> bool {
            false
        }
        fn get_byte(&self, _addr: &Address) -> Result<u8, MemoryAccessException> {
            Err(MemoryAccessException::new("no bytes"))
        }
        fn get_bytes(&self, _addr: &Address, _dest: &mut [u8]) -> usize {
            0
        }
        fn set_bytes(&mut self, _addr: &Address, _source: &[u8]) -> Result<(), MemoryAccessException> {
            Err(MemoryAccessException::new("read-only"))
        }
        fn get_block_by_name(&self, name: &str) -> Option<Arc<dyn MemoryBlock>> {
            self.blocks.iter().find(|b| b.get_name() == name).cloned()
        }
        fn get_blocks(&self) -> Vec<Arc<dyn MemoryBlock>> {
            self.blocks.clone()
        }
    }

    struct MockProgram {
        compiler_spec_id: &'static str,
        memory: Arc<FakeMemory>,
    }

    impl DomainObject for MockProgram {}

    impl Program for MockProgram {
        fn get_name(&self) -> String {
            "mock".to_string()
        }
        fn get_language_id(&self) -> String {
            "x86:LE:64:default".to_string()
        }
        fn get_compiler_spec_id(&self) -> Option<CompilerSpecID> {
            Some(CompilerSpecID::new(Some(self.compiler_spec_id)))
        }
        fn get_memory(&self) -> Option<Arc<dyn Memory>> {
            Some(self.memory.clone())
        }
    }

    fn program_with(compiler_spec_id: &'static str, block_names: &[&str]) -> MockProgram {
        let blocks = block_names
            .iter()
            .map(|name| -> Arc<dyn MemoryBlock> { Arc::new(NamedBlock { name: name.to_string() }) })
            .collect();
        MockProgram { compiler_spec_id, memory: Arc::new(FakeMemory { blocks }) }
    }

    #[test]
    fn identity_matches_the_java_constants() {
        let analyzer = GccExceptionAnalyzer::new();

        assert_eq!(analyzer.get_name(), "GCC Exception Handlers");
        assert_eq!(
            analyzer.get_description(),
            "Locates and annotates exception-handling infrastructure installed by the GCC compiler"
        );
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::ByteAnalyzer);
        assert!(!analyzer.supports_one_time_analysis());
        assert!(!analyzer.is_prototype());
    }

    #[test]
    fn priority_is_two_steps_after_format_analysis() {
        // Java: AnalysisPriority.FORMAT_ANALYSIS.after().after()
        let expected = AnalysisPriority::format_analysis().priority() + 2;
        assert_eq!(GccExceptionAnalyzer::new().get_priority().priority(), expected);
    }

    #[test]
    fn can_analyze_requires_a_gcc_or_default_compiler_spec() {
        let analyzer = GccExceptionAnalyzer::new();

        // gcc / default with an exception-handling section: analyzable.
        assert!(analyzer.can_analyze(&program_with("gcc", &[".eh_frame"])));
        assert!(analyzer.can_analyze(&program_with("GCC", &[".eh_frame"])));
        assert!(analyzer.can_analyze(&program_with("default", &[".eh_frame"])));

        // Any other compiler spec: not analyzable, section or no section.
        assert!(!analyzer.can_analyze(&program_with("windows", &[".eh_frame"])));
        assert!(!analyzer.can_analyze(&program_with("borlandcpp", &[".eh_frame_hdr"])));
    }

    #[test]
    fn can_analyze_recognizes_each_exception_handling_section() {
        let analyzer = GccExceptionAnalyzer::new();

        assert!(analyzer.can_analyze(&program_with("gcc", &[".eh_frame"])));
        assert!(analyzer.can_analyze(&program_with("gcc", &[".eh_frame_hdr"])));
        // .debug_frame is matched by prefix, so a suffixed block counts too.
        assert!(analyzer.can_analyze(&program_with("gcc", &[".debug_frame"])));
        assert!(analyzer.can_analyze(&program_with("gcc", &[".debug_frame.dwo"])));

        // A gcc program with no exception-handling section at all: nothing to do.
        assert!(!analyzer.can_analyze(&program_with("gcc", &[".text", ".data"])));
        // ARM support is disabled in the Java, so its sections do not qualify a program.
        assert!(!analyzer.can_analyze(&program_with("gcc", &[".ARM.exidx", ".ARM.extab"])));
    }

    #[test]
    fn try_catch_comments_match_the_java_text() {
        assert_eq!(
            GccExceptionAnalyzer::start_of_try_comment("00400100", "0040011f", "00400200"),
            "try { // try from 00400100 to 0040011f has its CatchHandler @ 00400200"
        );
        assert_eq!(
            GccExceptionAnalyzer::end_of_try_comment("00400100", "0040011f"),
            "} // end try from 00400100 to 0040011f"
        );
        assert_eq!(
            GccExceptionAnalyzer::start_of_catch_comment("type#1 @ 00400300", "00400100", "00400200"),
            "catch(type#1 @ 00400300) { ... } // from try @ 00400100 with catch @ 00400200"
        );
    }

    #[test]
    fn catch_param_info_is_empty_for_a_zero_filter_or_missing_type_address() {
        let Some(p) = x86_program("catch_param_info", &[Block { name: ".text", start: 0x1000, bytes: &[0; 8], execute: true }]) else {
            return;
        };
        // A real type: "type#<filter> @ <address>".
        let typed = TypeInfo { type_info_address: Some(at(&p, 0x400300)), action_filter: 2 };
        assert_eq!(GccExceptionAnalyzer::get_catch_param_info(&p, &typed), "type#2 @ 00400300");

        // Filter 0 is the catch-all cleanup entry -- Java renders it as "".
        let cleanup = TypeInfo { type_info_address: Some(at(&p, 0x400300)), action_filter: 0 };
        assert_eq!(GccExceptionAnalyzer::get_catch_param_info(&p, &cleanup), "");

        // Address.NO_ADDRESS (here: None) also renders as "".
        let no_address = TypeInfo { type_info_address: None, action_filter: 2 };
        assert_eq!(GccExceptionAnalyzer::get_catch_param_info(&p, &no_address), "");
    }

    /// An x86-64 program the way gcc lays out a C++ function with a `catch`: `.text` at 0x2000
    /// (the function is 0x2000..0x203f, its try block 0x2010..0x2013 and its landing pad 0x2020),
    /// `.eh_frame` at 0x1000 holding a `zPLR` CIE and the one FDE, whose augmentation data points
    /// at the LSDA in `.gcc_except_table` at 0x1500, and `.data` at 0x3000 holding the `type_info`
    /// the catch names.
    fn cxx_program(test: &str) -> Option<ProgramDB> {
        let mut eh_frame = Vec::new();
        // CIE: length, id, version, "zPLR", code align 1, data align -8, return column 16,
        // augmentation length 7: personality (udata4 0x2080), LSDA udata4, FDE pcrel|sdata4
        eh_frame.extend(26u32.to_le_bytes());
        eh_frame.extend(0u32.to_le_bytes());
        eh_frame.extend([1, b'z', b'P', b'L', b'R', 0, 1, 0x78, 0x10, 7]);
        eh_frame.push(0x03);
        eh_frame.extend(0x2080u32.to_le_bytes());
        eh_frame.extend([0x03, 0x1b]);
        eh_frame.extend([0x0c, 0x07, 0x08, 0x90, 0x01]);
        assert_eq!(eh_frame.len(), 30);
        // FDE at 0x101e: length 20, CIE pointer (back to 0x1000 from 0x1022), pc begin
        // (0x2000 - 0x1026), range 0x40, augmentation length 4, the LSDA pointer, instructions
        eh_frame.extend(20u32.to_le_bytes());
        eh_frame.extend(0x22u32.to_le_bytes());
        eh_frame.extend((0x2000i32 - 0x1026).to_le_bytes());
        eh_frame.extend(0x40u32.to_le_bytes());
        eh_frame.push(4);
        eh_frame.extend(0x1500u32.to_le_bytes());
        eh_frame.extend([0x41, 0x0e, 0x10]);
        // the end of the frame
        eh_frame.extend([0u8; 4]);

        // LSDA: LPStart omitted, TType udata4 at offset 0x0d (+2), call sites uleb128, 4 bytes of
        // them (position 0x10, length 4, landing pad 0x20, action 1), the action record (filter
        // 1, no next), a pad byte, and the type table's one entry (0x3000)
        let mut lsda = vec![0xff, 0x03, 0x0d, 0x01, 0x04, 0x10, 0x04, 0x20, 0x01, 0x01, 0x00, 0x00];
        lsda.extend(0x3000u32.to_le_bytes());

        let mut text = vec![0x90u8; 0x100];
        text[0x3f] = 0xc3;
        x86_program(
            test,
            &[
                Block { name: ".eh_frame", start: 0x1000, bytes: &eh_frame, execute: false },
                Block { name: ".gcc_except_table", start: 0x1500, bytes: &lsda, execute: false },
                Block { name: ".text", start: 0x2000, bytes: &text, execute: true },
                Block { name: ".data", start: 0x3000, bytes: &[0; 0x10], execute: false },
            ],
        )
    }

    fn data_layout(p: &ProgramDB, from: i64, to: i64) -> Vec<(i64, usize, String)> {
        (from..to)
            .filter_map(|offset| p.defined_data_at(&at(p, offset)))
            .map(|d| (d.address().offset(), d.length(), d.data_type().get_name()))
            .collect()
    }

    fn layout(rows: &[(i64, usize, &str)]) -> Vec<(i64, usize, String)> {
        rows.iter().map(|&(a, l, n)| (a, l, n.to_string())).collect()
    }

    #[test]
    fn disassembling_a_call_site_or_landing_pad_protects_it_from_clearing() {
        // Java: disassembleIfNeeded -> AutoAnalysisManager.setProtectedLocation(address), before
        // it looks at whether the address is code, so ClearFlowAndRepairCmd leaves it alone
        let Some(p) = cxx_program("disassembling_a_call_site_or_landing_pad_protects_it_from_clearing") else { return };
        assert!(!p.analysis_protected_locations().contains(&at(&p, 0x2020)));

        assert!(GccExceptionAnalyzer::disassemble_if_needed(&p, &at(&p, 0x2020)));
        // already code now: still protected, and a second location adds to the set
        assert!(!GccExceptionAnalyzer::disassemble_if_needed(&p, &at(&p, 0x2020)));
        GccExceptionAnalyzer::disassemble_if_needed(&p, &at(&p, 0x2010));

        let protected = p.analysis_protected_locations();
        assert!(protected.contains(&at(&p, 0x2020)));
        assert!(protected.contains(&at(&p, 0x2010)));
        assert!(!protected.contains(&at(&p, 0x2030)));
    }

    #[test]
    fn a_cxx_function_gets_its_frame_lsda_and_try_catch_marked_up() {
        let Some(mut p) = cxx_program("a_cxx_function_gets_its_frame_lsda_and_try_catch_marked_up") else { return };
        // the function's code is disassembled when the analyzer runs: a function is made at the
        // FDE's start only over an instruction
        crate::app::plugin::core::analysis::test_support::disassemble(&p, 0x2000);
        let mut analyzer = GccExceptionAnalyzer::new();
        assert!(run_added(&mut analyzer, &mut p, None));

        // the CIE: length, id, version, augmentation string, alignments, return column,
        // augmentation length, the personality encoding and pointer, the LSDA and FDE encodings,
        // and the initial instructions
        assert_eq!(
            data_layout(&p, 0x1000, 0x101e),
            layout(&[
                (0x1000, 4, "dword"),
                (0x1004, 4, "dword"),
                (0x1008, 1, "byte"),
                (0x1009, 5, "string"),
                (0x100e, 1, "uleb128"),
                (0x100f, 1, "sleb128"),
                (0x1010, 1, "byte"),
                (0x1011, 1, "uleb128"),
                (0x1012, 1, "dwfenc"),
                (0x1013, 4, "dword"),
                (0x1017, 1, "dwfenc"),
                (0x1018, 1, "dwfenc"),
                (0x1019, 5, "byte[5]"),
            ])
        );
        // the FDE: length, CIE pointer, pc begin, pc range (a dword: what follows is not zero),
        // augmentation length, the LSDA pointer, call frame instructions
        assert_eq!(
            data_layout(&p, 0x101e, 0x1036),
            layout(&[
                (0x101e, 4, "dword"),
                (0x1022, 4, "dword"),
                (0x1026, 4, "dword"),
                (0x102a, 4, "dword"),
                (0x102e, 1, "uleb128"),
                (0x102f, 4, "dword"),
                (0x1033, 3, "byte[3]"),
            ])
        );
        // the LSDA: header, call site record, action record, the type table's pad and entry
        assert_eq!(
            data_layout(&p, 0x1500, 0x1510),
            layout(&[
                (0x1500, 1, "dwfenc"),
                (0x1501, 1, "dwfenc"),
                (0x1502, 1, "uleb128"),
                (0x1503, 1, "dwfenc"),
                (0x1504, 1, "uleb128"),
                (0x1505, 1, "uleb128"),
                (0x1506, 1, "uleb128"),
                (0x1507, 1, "uleb128"),
                (0x1508, 1, "uleb128"),
                (0x1509, 1, "sleb128"),
                (0x150a, 1, "sleb128"),
                (0x150b, 1, "byte[1]"),
                (0x150c, 4, "dword"),
            ])
        );

        // labels, and the CIE's personality function; the FDE's code is not made a function (the
        // release asks for disassembly there)
        let symbols = p.get_symbol_table();
        let name_at = |offset: i64| symbols.read().unwrap().stored_primary_symbol(&at(&p, offset)).unwrap().map(|s| s.get_name().to_string());
        assert_eq!(name_at(0x1000).as_deref(), Some("cie_00001000"));
        assert_eq!(name_at(0x101e).as_deref(), Some("fde_0000101e"));
        assert_eq!(name_at(0x1500).as_deref(), Some("lsda_exception_table_00001500"));
        assert!(p.get_function_store().read().unwrap().function_at(&at(&p, 0x2000)).is_none());
        assert_eq!(p.references_from(&at(&p, 0x1013))[0].to_address(), at(&p, 0x2080));
        assert_eq!(p.references_from(&at(&p, 0x102f))[0].to_address(), at(&p, 0x1500));
        assert_eq!(p.references_from(&at(&p, 0x150c))[0].to_address(), at(&p, 0x3000));

        // the try and catch comments, and the code they refer to is disassembled
        assert_eq!(
            p.get_comment(CommentType::Pre, &at(&p, 0x2010)).as_deref(),
            Some("try { // try from 00002010 to 00002013 has its CatchHandler @ 00002020")
        );
        assert_eq!(p.get_comment(CommentType::Post, &at(&p, 0x2013)).as_deref(), Some("} // end try from 00002010 to 00002013"));
        assert_eq!(
            p.get_comment(CommentType::Pre, &at(&p, 0x2020)).as_deref(),
            Some("catch(type#1 @ 00003000) { ... } // from try @ 00002010 with catch @ 00002020")
        );
        let instructions = p.get_listing_store();
        assert!(instructions.read().unwrap().instruction_at(&at(&p, 0x2010)).is_some());
        assert!(instructions.read().unwrap().instruction_at(&at(&p, 0x2020)).is_some());

        // a second visit of the same program does nothing more
        let before = p.get_listing_store().read().unwrap().num_defined_data();
        assert!(run_added(&mut analyzer, &mut p, None));
        assert_eq!(p.get_listing_store().read().unwrap().num_defined_data(), before);
    }

    #[test]
    fn try_catch_comments_can_be_switched_off() {
        let Some(mut p) = cxx_program("try_catch_comments_can_be_switched_off") else { return };
        let mut analyzer = GccExceptionAnalyzer::new();
        analyzer.create_try_catch_comments_enabled = false;
        assert!(run_added(&mut analyzer, &mut p, None));
        assert!(p.get_comment(CommentType::Pre, &at(&p, 0x2010)).is_none());
        assert!(p.get_comment(CommentType::Post, &at(&p, 0x2013)).is_none());
        assert!(p.get_comment(CommentType::Pre, &at(&p, 0x2020)).is_none());
        // the sections are marked up all the same, and the code is disassembled
        assert_eq!(p.defined_data_at(&at(&p, 0x1000)).unwrap().length(), 4);
        assert!(p.get_listing_store().read().unwrap().instruction_at(&at(&p, 0x2020)).is_some());
    }

    #[test]
    fn a_program_that_is_not_a_database_program_is_left_alone() {
        let mut analyzer = GccExceptionAnalyzer::new();
        let mut program = program_with("gcc", &[".eh_frame"]);
        let result = analyzer.added(&mut program, &AddressSet::new(), &DummyMonitor, &mut MessageLog::new()).unwrap();
        assert!(!result);
    }

    #[test]
    fn an_error_in_a_section_is_logged_and_the_analysis_goes_on() {
        // an .eh_frame whose first entry is a CIE with an extended length: Java reports "ExtLength
        // is not completely implemented"
        let mut bytes = vec![0xff, 0xff, 0xff, 0xff];
        bytes.extend(0x20u64.to_le_bytes());
        bytes.resize(0x40, 0);
        let Some(mut p) = x86_program("an_error_in_a_section_is_logged", &[Block { name: ".eh_frame", start: 0x1000, bytes: &bytes, execute: false }]) else {
            return;
        };
        let mut log = MessageLog::new();
        let mut analyzer = GccExceptionAnalyzer::new();
        let all = crate::app::plugin::core::analysis::test_support::all_memory(&p);
        assert!(analyzer.added(&mut p, &all, &DummyMonitor, &mut log).unwrap());
        assert!(log.to_string().contains("Error analyzing GCC exception tables"), "{log}");
    }

    #[test]
    fn a_c_program_s_frame_has_functions_and_no_try_catch() {
        // the zR CIE and an FDE, as gcc emits for C: no LSDA
        let mut bytes = ZR_CIE.to_vec();
        bytes.extend(0x14u32.to_le_bytes());
        bytes.extend(0x1cu32.to_le_bytes());
        bytes.extend(0x0fe0u32.to_le_bytes());
        bytes.extend(0x10u32.to_le_bytes());
        bytes.extend([0x00, 0x41, 0x0e, 0x10, 0x00, 0x00, 0x00, 0x00]);
        bytes.extend([0u8; 4]);
        let Some(mut p) = x86_program(
            "a_c_program_s_frame_has_functions_and_no_try_catch",
            &[
                Block { name: ".eh_frame", start: 0x1000, bytes: &bytes, execute: false },
                Block { name: ".text", start: 0x2000, bytes: &[0x90; 0x10], execute: true },
            ],
        ) else {
            return;
        };
        crate::app::plugin::core::analysis::test_support::disassemble(&p, 0x2000);
        assert!(run_added(&mut GccExceptionAnalyzer::new(), &mut p, None));
        // the FDE's code is no function either: the release only schedules disassembly there
        assert!(p.get_function_store().read().unwrap().function_at(&at(&p, 0x2000)).is_none());
        assert!(p.get_comment(CommentType::Pre, &at(&p, 0x2000)).is_none());

        // over bytes that are not code no function is made, but the FDE's start is disassembled
        // by the analysis the analyzer asked for (`AutoAnalysisManager.disassemble`)
        let Some(mut q) = x86_program(
            "a_c_program_s_frame_over_undisassembled_code",
            &[
                Block { name: ".eh_frame", start: 0x1000, bytes: &bytes, execute: false },
                Block { name: ".text", start: 0x2000, bytes: &[0x90; 0x10], execute: true },
            ],
        ) else {
            return;
        };
        assert!(run_added(&mut GccExceptionAnalyzer::new(), &mut q, None));
        assert!(q.get_function_store().read().unwrap().function_at(&at(&q, 0x2000)).is_none());
        let requests = q.take_deferred_analyses();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].name, "Disassemble");
        assert!(requests[0].set.contains(&at(&q, 0x2000)));
        (requests[0].run)(&q, &requests[0].set, &crate::util::task::DummyMonitor);
        assert!(q.instruction_summaries(&at(&q, 0x2000), &at(&q, 0x2000)).len() == 1);
        assert!(q.get_function_store().read().unwrap().function_at(&at(&q, 0x2000)).is_none());
    }

    #[test]
    fn options_round_trip_the_try_catch_flag() {
        let mut analyzer = GccExceptionAnalyzer::new();
        // Java's OPTION_DEFAULT_CREATE_TRY_CATCHS_ENABLED.
        assert!(analyzer.create_try_catch_comments_enabled);

        struct OffOptions;
        impl Options for OffOptions {
            fn get_name(&self) -> String {
                "Analyzers".to_string()
            }
            fn get_boolean(&self, option_name: &str, default_value: bool) -> bool {
                if option_name == GccExceptionAnalyzer::OPTION_NAME_CREATE_TRY_CATCHS {
                    false
                } else {
                    default_value
                }
            }
        }

        let program = program_with("gcc", &[".eh_frame"]);
        analyzer.options_changed(&OffOptions, &program);
        assert!(!analyzer.create_try_catch_comments_enabled);

        // An options set that doesn't carry the option leaves the current value alone.
        struct EmptyOptions;
        impl Options for EmptyOptions {
            fn get_name(&self) -> String {
                "Analyzers".to_string()
            }
        }
        analyzer.options_changed(&EmptyOptions, &program);
        assert!(!analyzer.create_try_catch_comments_enabled);
    }
}
