//! Port of `ghidra.app.plugin.core.analysis.AARCH64PltThunkAnalyzer` ("AARCH64 ELF PLT Thunks"):
//! finds the entries of an AArch64 ELF `.plt` section by the byte patterns of
//! `aarch64-pltThunks.xml` (`adrp x16,..; ldr x17,[x16,..]; add x16,x16,..; br x17`) and makes
//! each a thunk function to the function its GOT slot holds.
//!
//! The analyzer is a byte analyzer that runs at `FORMAT_ANALYSIS` priority -- before any code is
//! analyzed -- so the thunks exist when the disassembler reaches the calls to them, and a call to
//! the thunk of a no-return import (`exit`, `abort`) is known not to fall through. For each match
//! the `br x17` is given a `CALL_RETURN` flow override and symbolic propagation of the match
//! finds the value of `x17`: the GOT slot's content, an address in the EXTERNAL block. The
//! function there (created, disassembling first if need be) is what the match thunks.
//!
//! # Rust shape
//!
//! Java's anonymous `ContextEvaluatorAdapter` becomes [`PltThunkEvaluator`], which forwards what it
//! does not override to a [`ContextEvaluatorAdapter`]. The vendored pattern file
//! (`ghidra-rs/data/patterns/AARCH64/aarch64-pltThunks.xml`) is compiled in and read once, as
//! Java reads it once per JVM.
//!
//! # Not ported
//!
//! * `Application.getModuleDataFile` and the `patternLoadFailed` latch: the compiled-in file
//!   either parses (covered by a test) or does not exist as a program.
//! * Error bookmarks are set as Java sets them; an `AssertException` for a destination that holds
//!   no code unit has no equivalent, since every address of memory holds one here.

use std::sync::{Arc, OnceLock};

use crate::app::analyzers::patterns::{PatternFile, Patterns, RecordingPatternFactory};
use crate::app::cmd::function::create_function_cmd::{function_at, CreateFunctionCmd};
use crate::app::cmd::function::create_thunk_function_cmd::CreateThunkFunctionCmd;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::program::database::program_db::ProgramDB;
use crate::program::disassemble::disassembler::Disassembler;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::data::data_type::DataType;
use crate::program::model::lang::{Language, Register};
use crate::program::model::listing::{bookmark_type, FlowOverride, Instruction, Program};
use crate::program::model::pcode::Varnode;
use crate::program::model::symbol::RefType;
use crate::program::util::context_evaluator::ContextEvaluator;
use crate::program::util::context_evaluator_adapter::ContextEvaluatorAdapter;
use crate::program::util::symbolic_propogator::SymbolicPropogator;
use crate::program::util::varnode_context::VarnodeContext;
use crate::util::bytesearch::pattern::Pattern;
use crate::util::bytesearch::{BulkPatternSearcher, BytePattern};
use crate::util::exception::CancelledException;
use crate::util::task::{DummyMonitor, TaskMonitor};

/// The patterns of `aarch64-pltThunks.xml`, read once; `None` if the file does not read.
fn thunk_patterns() -> Option<&'static Vec<Pattern>> {
    static PATTERNS: OnceLock<Option<Vec<Pattern>>> = OnceLock::new();
    PATTERNS
        .get_or_init(|| {
            let file: PatternFile = Patterns::vendored_file(AArch64PltThunkAnalyzer::PLT_THUNK_PATTERN_FILE)?;
            let mut patterns = Vec::new();
            Pattern::read_patterns(file.text, file.name, &mut patterns, &RecordingPatternFactory).ok()?;
            // every pattern must be a whole number of 4-byte instructions
            patterns.iter().all(|p| p.size() % 4 == 0).then_some(patterns)
        })
        .as_ref()
}

/// The analyzer. Port of `AARCH64PltThunkAnalyzer`.
pub struct AArch64PltThunkAnalyzer {
    base: AbstractAnalyzerBase,
}

impl AArch64PltThunkAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "AARCH64 ELF PLT Thunks";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Create AARM64 ELF PLT thunk functions";
    /// `PROCESSOR_NAME`.
    pub const PROCESSOR_NAME: &'static str = "AARCH64";
    /// `PLT_THUNK_PATTERN_FILE`.
    pub const PLT_THUNK_PATTERN_FILE: &'static str = "aarch64-pltThunks.xml";

    /// `AARCH64PltThunkAnalyzer()`: a byte analyzer (it assumes the ELF loader disassembled the PLT
    /// section), on by default, at `FORMAT_ANALYSIS` priority.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_default_enablement(true);
        base.set_priority(AnalysisPriority::format_analysis());
        AArch64PltThunkAnalyzer { base }
    }
}

impl Default for AArch64PltThunkAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for AArch64PltThunkAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// The program is of the `AARCH64` processor, has the register `x17`, and the thunk patterns
    /// read.
    fn can_analyze(&self, program: &dyn Program) -> bool {
        let Some(db) = program.as_program_db() else { return false };
        // a language decoded without a description has no processor
        db.get_language().processor_name().is_some_and(|name| name == Self::PROCESSOR_NAME)
            && thunk_patterns().is_some()
            && db.get_language().get_register_by_name("x17").is_some()
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(false) };
        let Some(patterns) = thunk_patterns() else { return Ok(false) };
        let Some(x17) = program.get_language().and_then(|l| l.get_register_by_name("x17")) else { return Ok(false) };

        let (block_start, block_end) = {
            let Some(memory) = program.get_memory() else { return Ok(true) };
            let Some(block) = memory.get_block_by_name(".plt") else { return Ok(true) };
            (block.get_start(), block.get_end())
        };

        let mut set = set.intersect_range(&block_start, &block_end);
        Self::remove_function_bodies(db, &mut set, monitor)?;
        if set.is_empty() {
            return Ok(true);
        }

        let searcher = BulkPatternSearcher::new(patterns.clone());
        monitor.set_indeterminate(true);
        monitor.set_progress(0);

        let mut ranges = set.address_ranges();
        while let Some(range) = ranges.next() {
            let mut bytes = vec![0u8; range.length() as usize];
            let read = program.get_memory().map_or(0, |m| m.get_bytes(range.min_address(), &mut bytes));
            if read != bytes.len() {
                log.append_msg("Expected initialized .plt section block");
                return Ok(false);
            }
            let mut matches = Vec::new();
            searcher.search(&bytes, &mut matches);
            for found in matches {
                let offset = found.get_start() as i64 + i64::from(found.get_pattern().get_mark_offset());
                let Ok(entry) = range.min_address().add(offset) else {
                    log.append_msg("Expected initialized .plt section block: address out of bounds");
                    continue;
                };
                Self::analyze_plt_thunk(db, &x17, &entry, found.get_length(), monitor)?;
            }
        }
        Ok(true)
    }
}

impl AArch64PltThunkAnalyzer {
    /// `removeFunctionBodies`: only importer disassembly not yet claimed by function bodies is
    /// processed.
    fn remove_function_bodies(
        program: &ProgramDB,
        set: &mut AddressSet,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        if set.is_empty() {
            return Ok(());
        }
        let bodies: Vec<AddressSet> = {
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            functions
                .functions_overlapping(&*set)
                .into_iter()
                .filter_map(|id| functions.function(id).map(|f| f.body().clone()))
                .collect()
        };
        for body in bodies {
            monitor.check_cancelled()?;
            set.delete_set(&body);
        }
        Ok(())
    }

    /// `analyzePltThunk`: flows constants through the `thunk_size` bytes at `entry`; the `br x17`
    /// that ends them becomes a call-return and the thunk is created to the function `x17` points
    /// at.
    fn analyze_plt_thunk(
        program: &ProgramDB,
        x17: &Register,
        entry: &Address,
        thunk_size: usize,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let shared = Arc::new(program.shared_handle());
        let mut sym_eval = SymbolicPropogator::with_options(shared, false);
        sym_eval.set_param_ref_check(false);
        sym_eval.set_return_ref_check(false);
        sym_eval.set_stored_ref_check(false);

        let Ok(end) = entry.add(thunk_size as i64 - 1) else { return Ok(()) };
        let thunk_body = AddressSet::from_start_end(entry.clone(), end);

        let mut eval = PltThunkEvaluator {
            adapter: ContextEvaluatorAdapter::new(),
            program,
            x17: x17.clone(),
            entry: entry.clone(),
            thunk_body: thunk_body.clone(),
            monitor,
        };
        sym_eval.flow_constants(entry, Some(&thunk_body), &mut eval, false, monitor)?;
        Ok(())
    }

    /// `createDestinationFunction`: the function at `addr`, created (disassembling the bytes
    /// there first when they are undefined) if need be. `None`, with an error bookmark at the
    /// source or the destination, when the destination is not memory or is not the start of code.
    fn create_destination_function(
        program: &ProgramDB,
        addr: &Address,
        flow_from_addr: &Address,
        monitor: &dyn TaskMonitor,
    ) -> Option<Address> {
        let bookmark = |at: &Address, category: &str, comment: String| {
            program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                at,
                bookmark_type::ERROR,
                category,
                &comment,
            );
        };
        if !Program::get_memory(program).is_some_and(|m| m.contains(addr)) {
            bookmark(flow_from_addr, "Bad Reference", format!("No memory for PLT Thunk destination at {addr}"));
            return None;
        }
        if function_at(program, addr).is_some() {
            return Some(addr.clone());
        }

        let (instruction_here, instruction_containing, data_here, data_containing) = {
            let listing = program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            (
                listing.instruction_at(addr).is_some(),
                listing.instruction_containing(addr).is_some(),
                listing.defined_data_at(addr).is_some(),
                listing.defined_data_containing(addr).map(|d| d.address().clone()),
            )
        };
        if instruction_containing && !instruction_here {
            bookmark(addr, "Code Unit Conflict", format!("Expected function entry at {addr} referenced by PLT Thunk at {flow_from_addr}"));
            return None;
        }
        if let Some(start) = data_containing.filter(|start| start != addr) {
            bookmark(&start, "Code Unit Conflict", format!("Expected function entry at {addr} referenced by PLT Thunk at {flow_from_addr}"));
            return None;
        }
        if data_here {
            bookmark(addr, "Code Unit Conflict", format!("Expected function entry referenced by PLT Thunk at {flow_from_addr}"));
            return None;
        }
        if !instruction_here {
            // undefined: DisassembleCommand(addr, null, true)
            let mut disassembler = Disassembler::get_program_disassembler(program, Arc::new(DummyMonitor), None);
            disassembler.disassemble_program(program, addr, None, true);
            let listing = program.get_listing_store();
            if listing.read().unwrap_or_else(|p| p.into_inner()).instruction_at(addr).is_none() {
                return None;
            }
        }
        if CreateFunctionCmd::for_entry(addr.clone()).apply(program, monitor) {
            function_at(program, addr).map(|_| addr.clone())
        } else {
            None
        }
    }
}

/// Java's anonymous `ContextEvaluatorAdapter` of `analyzePltThunk`.
struct PltThunkEvaluator<'a> {
    adapter: ContextEvaluatorAdapter,
    program: &'a ProgramDB,
    x17: Register,
    entry: Address,
    thunk_body: AddressSet,
    monitor: &'a dyn TaskMonitor,
}

impl ContextEvaluator for PltThunkEvaluator<'_> {
    fn evaluate_context_before(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        self.adapter.evaluate_context_before(context, instr)
    }

    fn evaluate_context(&mut self, context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        self.adapter.evaluate_context(context, instr)
    }

    fn evaluate_reference(
        &mut self,
        _context: &mut VarnodeContext,
        _instr: &dyn Instruction,
        _pcodeop: i32,
        _address: &Address,
        _size: i32,
        _data_type: Option<&dyn DataType>,
        _ref_type: RefType,
    ) -> bool {
        true
    }

    fn evaluate_constant(
        &mut self,
        context: &mut VarnodeContext,
        instr: &dyn Instruction,
        pcodeop: i32,
        constant: &Address,
        size: i32,
        data_type: Option<&dyn DataType>,
        ref_type: RefType,
    ) -> Option<Address> {
        self.adapter.evaluate_constant(context, instr, pcodeop, constant, size, data_type, ref_type)
    }

    fn evaluate_destination(&mut self, context: &mut VarnodeContext, instruction: &dyn Instruction) -> bool {
        // We only handle indirect branch through x17 register
        let is_br_x17 = instruction.get_mnemonic_string() == "br"
            && Instruction::get_register(instruction, 0).is_some_and(|r| r == self.x17);
        if !is_br_x17 {
            return true;
        }
        // Change br flow to call-return
        let at = instruction.get_min_address();
        let _ = self.program.set_flow_override(&at, FlowOverride::CallReturn);

        use crate::program::model::lang::processor_context_view::ProcessorContextView;
        let x17_value = context.get_register_value(&self.x17);
        if let Some(value) = x17_value.filter(|v| v.has_value()) {
            if let Some(unsigned) = value.unsigned_value() {
                let destination = self.entry.space().address(unsigned as i64);
                if let Some(thunked) =
                    AArch64PltThunkAnalyzer::create_destination_function(self.program, &destination, &at, self.monitor)
                {
                    CreateThunkFunctionCmd::new(
                        self.entry.clone(),
                        Some(self.thunk_body.clone()),
                        Some(thunked),
                        &[],
                    )
                    .apply(self.program, self.monitor);
                }
            }
        }
        true
    }

    fn evaluate_return(
        &mut self,
        ret_vn: &Varnode,
        context: &mut VarnodeContext,
        instruction: &dyn Instruction,
    ) -> bool {
        self.adapter.evaluate_return(ret_vn, context, instruction)
    }

    fn unknown_value(
        &mut self,
        context: &mut VarnodeContext,
        instruction: &dyn Instruction,
        node: &Varnode,
    ) -> Option<i64> {
        self.adapter.unknown_value(context, instruction, node)
    }

    /// Should never happen - just in case.
    fn follow_false_conditional_branches(&self) -> bool {
        false
    }

    fn evaluate_symbolic_reference(
        &mut self,
        context: &mut VarnodeContext,
        instr: &dyn Instruction,
        address: &Address,
    ) -> bool {
        self.adapter.evaluate_symbolic_reference(context, instr, address)
    }

    fn allow_access(&mut self, _context: &mut VarnodeContext, _addr: &Address) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::analyzer::Analyzer;

    #[test]
    fn it_is_a_default_on_byte_analyzer_that_runs_with_the_format_analyzers() {
        let analyzer = AArch64PltThunkAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "AARCH64 ELF PLT Thunks");
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::ByteAnalyzer);
        assert_eq!(analyzer.get_priority().priority(), AnalysisPriority::format_analysis().priority());
    }

    #[test]
    fn the_vendored_thunk_patterns_read_and_match_a_plt_entry() {
        let patterns = thunk_patterns().expect("aarch64-pltThunks.xml reads");
        assert_eq!(patterns.len(), 2);
        assert!(patterns.iter().all(|p| p.size() == 16));
        // adrp x16,#0x1020000; ldr x17,[x16,#0xb20]; add x16,x16,#0xb20; br x17
        let entry: [u8; 16] = [0x10, 0x01, 0x00, 0xb0, 0x11, 0x92, 0x45, 0xf9, 0x10, 0x82, 0x2c, 0x91, 0x20, 0x02, 0x1f, 0xd6];
        let searcher = BulkPatternSearcher::new(patterns.clone());
        let mut found = Vec::new();
        searcher.search(&entry, &mut found);
        assert_eq!(found.len(), 1, "the 64-bit PLT pattern matches the entry");
        assert_eq!((found[0].get_start(), found[0].get_length()), (0, 16));
    }

    /// A hand-assembled AArch64 program (see `x86_program`): a `.plt` entry at 0x1000 whose GOT
    /// slot (0x2010) holds 0x3000, and a `ret` there.
    fn plt_program(test: &str, plt: &[u8; 16]) -> Option<ProgramDB> {
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
            require_ghidra_distribution, SleighLanguageProvider,
        };
        use crate::program::model::lang::LanguageID;
        use crate::program::util::default_language_service::DefaultLanguageService;
        let dist = require_ghidra_distribution(test)?;
        let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
        let language = service.get_sleigh_language(&LanguageID::new("AARCH64:LE:64:v8A").unwrap()).unwrap();
        let program = ProgramDB::new("test".into(), language.clone()).unwrap();
        let mut got = vec![0u8; 0x20];
        got[0x10..0x18].copy_from_slice(&0x3000u64.to_le_bytes());
        {
            let memory = program.get_memory();
            let mut memory = memory.write().unwrap();
            for (name, start, bytes, execute) in [
                (".plt", 0x1000, plt.to_vec(), true),
                (".got", 0x2000, got, false),
                (".text", 0x3000, vec![0xc0, 0x03, 0x5f, 0xd6], true),
            ] {
                let start = Address::new(language.get_default_space(), start);
                let len = bytes.len() as i64;
                let handle = memory
                    .create_initialized_block(name, &start, Some(&mut &bytes[..]), len, None, false)
                    .unwrap();
                handle.write().unwrap().set_execute(execute);
            }
        }
        Some(program)
    }

    const PLT_ENTRY: [u8; 16] = [0x10, 0x00, 0x00, 0xb0, 0x11, 0x0a, 0x40, 0xf9, 0x10, 0x42, 0x00, 0x91, 0x20, 0x02, 0x1f, 0xd6];

    #[test]
    fn a_plt_entry_becomes_a_thunk_of_the_function_its_got_slot_points_to() {
        let Some(mut program) = plt_program("a_plt_entry_becomes_a_thunk_of_the_function_its_got_slot_points_to", &PLT_ENTRY)
        else {
            return;
        };
        let space = program.get_language().get_default_space();
        let at = |offset: i64| Address::new(space.clone(), offset);
        // the ELF loader disassembles the PLT before analysis
        let mut disassembler = Disassembler::get_program_disassembler(&program, Arc::new(DummyMonitor), None);
        disassembler.disassemble_program(&program, &at(0x1000), None, true);
        drop(disassembler);
        assert!(function_at(&program, &at(0x1000)).is_none());

        let mut analyzer = AArch64PltThunkAnalyzer::new();
        assert!(Analyzer::can_analyze(&analyzer, &program));
        let mut whole = AddressSet::new();
        whole.add_range(&at(0x1000), &at(0x100f));
        assert!(Analyzer::added(&mut analyzer, &mut program, &whole, &DummyMonitor, &mut MessageLog::new()).unwrap());

        let thunk = function_at(&program, &at(0x1000)).expect("a function at the PLT entry");
        assert!(thunk.is_thunk());
        let target = function_at(&program, &at(0x3000)).expect("the function in the GOT slot is created");
        assert_eq!(thunk.thunk_target(), Some(target.id()));
        assert_eq!(thunk.body().num_addresses(), 16);
        // `br x17` no longer ends the thunk's flow as a jump: it is a call-return
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap();
        let br = listing.instruction_at(&at(0x100c)).expect("br x17");
        assert_eq!(listing.record(br).flow_override(), FlowOverride::CallReturn);
    }

    #[test]
    fn bytes_that_are_not_a_plt_entry_are_left_alone() {
        let mut other = PLT_ENTRY;
        other[12] = 0x00; // not `br x17`
        let Some(mut program) = plt_program("bytes_that_are_not_a_plt_entry_are_left_alone", &other) else { return };
        let space = program.get_language().get_default_space();
        let at = |offset: i64| Address::new(space.clone(), offset);
        let mut analyzer = AArch64PltThunkAnalyzer::new();
        let mut whole = AddressSet::new();
        whole.add_range(&at(0x1000), &at(0x100f));
        Analyzer::added(&mut analyzer, &mut program, &whole, &DummyMonitor, &mut MessageLog::new()).unwrap();
        assert!(program.get_function_store().read().unwrap().functions().next().is_none());
    }

    #[test]
    fn a_program_of_another_processor_is_not_analyzed() {
        use crate::app::plugin::core::analysis::test_support::{x86_program, Block};
        let Some(program) = x86_program(
            "a_program_of_another_processor_is_not_analyzed",
            &[Block { name: ".plt", start: 0x1000, bytes: &PLT_ENTRY, execute: true }],
        ) else {
            return;
        };
        assert!(!Analyzer::can_analyze(&AArch64PltThunkAnalyzer::new(), &program));
    }

    #[test]
    fn a_pattern_file_with_a_ragged_length_would_be_refused() {
        let xml = "<patternlist><pattern><data>0x20 0x02 0x1f</data></pattern></patternlist>";
        let mut patterns = Vec::new();
        Pattern::read_patterns(xml, "ragged.xml", &mut patterns, &RecordingPatternFactory).unwrap();
        assert!(!patterns.iter().all(|p| p.size() % 4 == 0));
    }
}
