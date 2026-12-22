//! Port of `ghidra.app.plugin.core.analysis.ConstantPropagationAnalyzer`.
//!
//! Flows constants through every function (and every stretch of code that is not in one) and lets
//! the propagator lay references down for the computed addresses it finds: the constant a
//! `mov rax,[rip+got]; call rax` loads, the pointer passed to a call, a pointer stored to memory.
//!
//! # Rust shape
//!
//! Java's class is the generic ("Basic") analyzer and the base of one subclass per processor
//! (`X86Analyzer`, `ArmAnalyzer`, ...) which override `canAnalyze` and `flowConstants` and register
//! themselves with `claimProcessor` so the generic analyzer steps aside for their processor. Here
//! the analyzer holds a [`ProcessorFlavor`] naming the processor it is for; the processor-specific
//! `flowConstants` is chosen from it, and the subclass types
//! ([`X86Analyzer`](crate::app::plugin::core::analysis::x86_analyzer::X86Analyzer)) wrap it.
//!
//! # Differences from Java
//!
//! * **Single-threaded.** Java runs the per-function flows on up to `Max Threads` worker threads
//!   (default 2); the flows here run one after another in address order. The `Max Threads` option
//!   is registered and read, and has no further effect.
//! * **`canAnalyze` and the options.** Java's `canAnalyze` also stores program-dependent option
//!   defaults in the analyzer's fields. `canAnalyze` takes `&self` here, so those defaults are
//!   worked out by [`ProgramDefaults`] when the options are registered, and applied by
//!   `optionsChanged` or, if that was never called, at the start of `added`.
//! * The default address space is never a `SegmentedAddressSpace` in this crate's address model,
//!   so "Function parameter/return Pointer analysis" defaults to on.
//! * `markDataAsConstant` is not ported: it sets a mutability setting on a `Data`, and defined
//!   data here carries no settings. `runAddressAnalysis` (an unused parallel variant of
//!   `analyzeLocation` over a set of locations) is not ported either.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use crate::app::plugin::core::analysis::constant_propagation_context_evaluator::{
    ConstantPropagationContextEvaluator, ProcessorChecks,
};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::data::undefined::get_undefined_data_type;
use crate::program::model::lang::Language;
use crate::program::model::listing::Program;
use crate::program::model::mem::Memory;
use crate::program::model::symbol::Reference;
use crate::program::util::symbolic_propogator::SymbolicPropogator;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `RISCVAddressAnalyzer.RISCV___GLOBAL_POINTER`.
const RISCV_GLOBAL_POINTER: &str = "__global_pointer$";

/// The processors a more specific analyzer has claimed (`handledProcessors`).
fn handled_processors() -> &'static Mutex<HashSet<String>> {
    static HANDLED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    HANDLED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// `claimProcessor`: registers a more specific analyzer, so the generic analyzer does not also
/// run on programs of that processor.
pub fn claim_processor(processor_name: &str) {
    handled_processors().lock().unwrap_or_else(|p| p.into_inner()).insert(processor_name.to_string());
}

/// `isClaimedProcessor`.
pub fn is_claimed_processor(processor_name: &str) -> bool {
    handled_processors().lock().unwrap_or_else(|p| p.into_inner()).contains(processor_name)
}

/// Which processor-specific behavior an analyzer has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessorFlavor {
    /// The generic analyzer, named `Basic`.
    Basic,
    /// `X86Analyzer`.
    X86,
    /// `ArmAnalyzer`.
    Arm,
    /// `MipsAddressAnalyzer`.
    Mips,
    /// `RISCVAddressAnalyzer`: the generic evaluator (its overrides only return `mustStopNow`, which is
    /// never set), after assuming the `gp` register's value at every function entry.
    Riscv,
    /// `LoongsonAnalyzer`: the generic evaluator, except that a return to a constant address becomes a call-return.
    Loongarch,
    /// `PowerPCAddressAnalyzer`: propagates `r2` (and `r30`) into the functions a function calls and filters the
    /// references a PowerPC instruction cannot hold (see
    /// [`ConstantPropagationContextEvaluator::with_ppc`](crate::app::plugin::core::analysis::constant_propagation_context_evaluator::ConstantPropagationContextEvaluator::with_ppc)).
    PowerPc,
    /// `SparcAnalyzer`: the evaluator treats a call whose delay slot sets the `o7` link register from a non-constant
    /// (a `restore`) as a call that shares the callee's return. Runs after function analysis.
    Sparc,
}

impl ProcessorFlavor {
    /// The processor name the analyzer claims (`"Basic"` for the generic analyzer).
    pub fn processor_name(self) -> &'static str {
        match self {
            ProcessorFlavor::Basic => "Basic",
            ProcessorFlavor::X86 => "x86",
            ProcessorFlavor::Arm => "ARM",
            ProcessorFlavor::Mips => "MIPS",
            ProcessorFlavor::Riscv => "RISCV",
            ProcessorFlavor::Loongarch => "Loongarch",
            ProcessorFlavor::PowerPc => "PowerPC",
            ProcessorFlavor::Sparc => "Sparc",
        }
    }

    fn checks(self) -> ProcessorChecks {
        match self {
            ProcessorFlavor::Basic | ProcessorFlavor::Riscv => ProcessorChecks::Generic,
            ProcessorFlavor::Loongarch => ProcessorChecks::Loongarch,
            ProcessorFlavor::X86 => ProcessorChecks::X86,
            ProcessorFlavor::Arm => ProcessorChecks::Arm,
            ProcessorFlavor::Mips => ProcessorChecks::Mips,
            ProcessorFlavor::PowerPc => ProcessorChecks::PowerPc,
            ProcessorFlavor::Sparc => ProcessorChecks::Sparc,
        }
    }
}

/// The option values `canAnalyze` derives from the program being analyzed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramDefaults {
    /// `checkPointerParamRefsOption`: for a small address space or a Harvard architecture, only
    /// trust a parameter whose data type is a known pointer.
    pub check_pointer_param_refs: bool,
    /// `checkStoredRefsOption`.
    pub check_stored_refs: bool,
    /// `minSpeculativeRefAddress`: sixteen times the default space's size in bits.
    pub min_speculative_ref_address: i64,
    /// `maxSpeculativeRefAddress`: eight times the default space's size in bits.
    pub max_speculative_ref_address: i64,
    /// `checkParamRefsOption`: off for a segmented default space.
    pub check_param_refs: bool,
}

impl ProgramDefaults {
    /// The defaults for `program` (the body of Java's `canAnalyze` before its processor test).
    pub fn of(program: &ProgramDB) -> ProgramDefaults {
        let language = program.get_language();
        // don't look for constant passing in things that have a small address space, or is
        // segmented unless there is a good data type at the location
        let is_harvard = language.get_default_space().space_id() != language.get_default_data_space().space_id();
        let pointer_size = Program::get_default_pointer_size(program);
        let size = i64::from(language.get_default_space().size());
        ProgramDefaults {
            check_pointer_param_refs: pointer_size <= 2 || is_harvard,
            check_stored_refs: pointer_size > 2 && !is_harvard,
            min_speculative_ref_address: size * 16,
            max_speculative_ref_address: size * 8,
            check_param_refs: true,
        }
    }
}

/// The constant propagation analyzer.
///
/// Port of `ConstantPropagationAnalyzer` (with the flavors of its processor subclasses).
pub struct ConstantPropagationAnalyzer {
    base: AbstractAnalyzerBase,
    flavor: ProcessorFlavor,
    check_param_refs_option: bool,
    check_pointer_param_refs_option: bool,
    check_stored_refs_option: bool,
    trust_write_mem_option: bool,
    create_complex_data_from_pointers: bool,
    max_thread_count: i32,
    min_store_load_ref_address: i64,
    min_speculative_ref_address: i64,
    max_speculative_ref_address: i64,
    /// Whether the program-dependent defaults have been applied to the option fields.
    program_defaults_applied: bool,
    /// `MipsAddressAnalyzer.gp_assumption_value`: the value of `gp` the functions flowed from now on
    /// are assumed to start with.
    mips_gp_assumption: std::sync::Arc<Mutex<Option<Address>>>,
    /// `MipsAddressAnalyzer.assumeT9EntryAddress`.
    mips_assume_t9_entry: bool,
    /// `MipsAddressAnalyzer.discoverGlobalGPSetting`.
    mips_discover_global_gp: bool,
    /// `RISCVAddressAnalyzer.gp_assumption_value`: the address of `__global_pointer$`, which every function
    /// without a `gp` value of its own is assumed to start with.
    gp_assumption: Option<Address>,
    /// `PowerPCAddressAnalyzer.propagateR2value`.
    ppc_propagate_r2: bool,
    /// `PowerPCAddressAnalyzer.propagateR30value`.
    ppc_propagate_r30: bool,
    /// `PowerPCAddressAnalyzer.markupDualInstructionOption`.
    ppc_mark_dual: bool,
    /// `PowerPCAddressAnalyzer.checkHighNibbleOption`.
    ppc_check_high_nibble: bool,
    /// Whether the program-dependent defaults of the `r2`/`r30` options (the values `registerOptions` registers and
    /// `optionsChanged` then reads) have been applied to the fields, by either of them or by the first `added`.
    ppc_options_applied: bool,
    /// `SparcAnalyzer.o7CallReturnAnalysis`.
    sparc_o7_call_return_analysis: bool,
}

impl ConstantPropagationAnalyzer {
    /// `MipsAddressAnalyzer.OPTION_NAME_ASSUME_T9_ENTRY`.
    pub const MIPS_ASSUME_T9_ENTRY_OPTION_NAME: &'static str = "Assume T9 set to Function entry";
    const MIPS_ASSUME_T9_ENTRY_OPTION_DESCRIPTION: &'static str =
        "Turn on to assume that T9 is set to the entry address of a function when unset T9 register usage encountered";
    /// `MipsAddressAnalyzer.OPTION_NAME_RECOVER_GP`.
    pub const MIPS_RECOVER_GP_OPTION_NAME: &'static str = "Recover global GP register writes";
    const MIPS_RECOVER_GP_OPTION_DESCRIPTION: &'static str =
        "Discover writes to the global GP register and assume as constant at the start of functions if only one value has been discovered.";

    /// `PowerPCAddressAnalyzer.OPTION_NAME_PROPAGATE_R2`.
    pub const PPC_PROPAGATE_R2_OPTION_NAME: &'static str = "Propagate r2 register value";
    const PPC_PROPAGATE_R2_OPTION_DESCRIPTION: &'static str =
        "Propagate r2 register value into called functions\nto facilitate function descriptor resolution.";
    /// `PowerPCAddressAnalyzer.OPTION_NAME_PROPAGATE_R30`.
    pub const PPC_PROPAGATE_R30_OPTION_NAME: &'static str = "Propagate r30 register value";
    const PPC_PROPAGATE_R30_OPTION_DESCRIPTION: &'static str = "Propagate r30 register value into called functions\n";
    /// `PowerPCAddressAnalyzer.OPTION_NAME_MARK_DUAL_INSTRUCTION`.
    pub const PPC_MARK_DUAL_OPTION_NAME: &'static str = "Mark dual instruction references";
    const PPC_MARK_DUAL_OPTION_DESCRIPTION: &'static str =
        "Turn on to mark all potential dual instruction refs,\n(lis - addi/orri/subi)\neven if they are not seen to be used as a reference.";
    /// `PowerPCAddressAnalyzer.OPTION_NAME_CHECK_NIBBLE`.
    pub const PPC_CHECK_NIBBLE_OPTION_NAME: &'static str = "Restrict Address to same 256M page";
    /// `SparcAnalyzer.O7_CALLRETURN_NAME`.
    pub const SPARC_O7_CALLRETURN_OPTION_NAME: &'static str = "Call/Return o7 check";
    const SPARC_O7_CALLRETURN_OPTION_DESCRIPTION: &'static str =
        "Turn on check for setting of o7 return link register in delay slot of all calls";

    const NAME: &'static str = " Constant Reference Analyzer";
    const DESCRIPTION: &'static str =
        " Constant Propagation Analyzer for constant references computed with multiple instructions.";

    /// `OPTION_NAME`.
    pub const OPTION_NAME: &'static str = "Function parameter/return Pointer analysis";
    const OPTION_DESCRIPTION: &'static str =
        "Turn on to check if values passed as parameters or returned could be pointer references";
    /// `POINTER_PARAM_OPTION_NAME`.
    pub const POINTER_PARAM_OPTION_NAME: &'static str = "Require pointer param data type";
    const POINTER_PARAM_OPTION_DESCRIPTION: &'static str =
        "Turn on to require values passed as parameters or returned to be a known pointer data type";
    /// `STORED_OPTION_NAME`.
    pub const STORED_OPTION_NAME: &'static str = "Stored Value Pointer analysis";
    const STORED_OPTION_DESCRIPTION: &'static str =
        "Turn on to check if values stored into memory or the stack could be pointer references";
    /// `TRUST_WRITEMEM_OPTION_NAME`.
    pub const TRUST_WRITEMEM_OPTION_NAME: &'static str = "Trust values read from writable memory";
    const TRUST_WRITEMEM_OPTION_DESCRIPTION: &'static str = "Turn on to trust values read from writable memory";
    /// `MAX_THREAD_COUNT_OPTION_NAME`.
    pub const MAX_THREAD_COUNT_OPTION_NAME: &'static str = "Max Threads";
    const MAX_THREAD_COUNT_OPTION_DESCRIPTION: &'static str =
        "Maximum threads for constant propagation.  Too many threads causes thrashing in DB.";
    /// `MIN_KNOWN_REFADDRESS_OPTION_NAME`.
    pub const MIN_KNOWN_REFADDRESS_OPTION_NAME: &'static str = "Min absolute reference";
    const MIN_KNOWN_REFADDRESS_OPTION_DESCRIPTION: &'static str =
        "Minimum address for calcuated constant store/load references";
    /// `MIN_SPECULATIVE_REFADDRESS_OPTION_NAME`.
    pub const MIN_SPECULATIVE_REFADDRESS_OPTION_NAME: &'static str = "Speculative reference min";
    const MIN_SPECULATIVE_REFADDRESS_OPTION_DESCRIPTION: &'static str =
        "Minimum speculative reference address for offsets and parameters";
    /// `MAX_SPECULATIVE_REFADDRESS_OPTION_NAME`.
    pub const MAX_SPECULATIVE_REFADDRESS_OPTION_NAME: &'static str = "Speculative reference max";
    const MAX_SPECULATIVE_REFADDRESS_OPTION_DESCRIPTION: &'static str =
        "Prototype - Maxmimum speculative reference address offset from the end of memory for offsets and parameters";
    /// `CREATE_COMPLEX_DATA_FROM_POINTERS_OPTION_NAME`.
    pub const CREATE_COMPLEX_DATA_FROM_POINTERS_OPTION_NAME: &'static str = "Create Data from pointer";
    const CREATE_COMPLEX_DATA_FROM_POINTERS_OPTION_DESCRIPTION: &'static str =
        "Create complex data types from pointers if the data type is known, currently from function parameters.";

    /// `NOTIFICATION_INTERVAL`.
    const NOTIFICATION_INTERVAL: i64 = 100;

    /// `ConstantPropagationAnalyzer()`: the generic analyzer.
    pub fn new() -> Self {
        Self::for_flavor(ProcessorFlavor::Basic)
    }

    /// `ConstantPropagationAnalyzer(String processorName)` for the processors with a flavor:
    /// claims the processor, named `"<processor> Constant Reference Analyzer"`, an instruction
    /// analyzer that runs just before reference analysis (`REFERENCE_ANALYSIS.before()` four
    /// times), enabled by default.
    pub fn for_flavor(flavor: ProcessorFlavor) -> Self {
        let processor_name = flavor.processor_name();
        claim_processor(processor_name);
        let mut base = AbstractAnalyzerBase::new(
            format!("{processor_name}{}", Self::NAME),
            format!("{processor_name}{}", Self::DESCRIPTION),
            AnalyzerType::InstructionAnalyzer,
        );
        base.set_priority(AnalysisPriority::reference_analysis().before().before().before().before());
        if flavor == ProcessorFlavor::Sparc {
            // `SparcAnalyzer()`: setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after())
            base.set_priority(AnalysisPriority::function_analysis().after());
        }
        // always enabled, will be disabled if another analyzer has claimed/registered for a real
        // processor in the canAnalyze() function.
        base.set_default_enablement(true);
        ConstantPropagationAnalyzer {
            base,
            flavor,
            check_param_refs_option: true,
            check_pointer_param_refs_option: false,
            check_stored_refs_option: true,
            trust_write_mem_option: true,
            create_complex_data_from_pointers: false,
            max_thread_count: 2,
            min_store_load_ref_address: 4,
            min_speculative_ref_address: 1024,
            max_speculative_ref_address: 256,
            program_defaults_applied: false,
            mips_gp_assumption: std::sync::Arc::new(Mutex::new(None)),
            mips_assume_t9_entry: true,
            mips_discover_global_gp: true,
            gp_assumption: None,
            ppc_propagate_r2: false,
            ppc_propagate_r30: false,
            ppc_mark_dual: false,
            ppc_check_high_nibble: false,
            ppc_options_applied: false,
            sparc_o7_call_return_analysis: true,
        }
    }

    /// `MipsAddressAnalyzer.checkForGlobalGP`: the value `gp` is assumed to have on entry to a
    /// function, from the `_mips_gp_value` label the loader made, the `gp` context already set in
    /// `set`, or the `_gp` (or only `_gp_1`) label.
    fn check_for_global_gp(&self, program: &ProgramDB, set: &dyn AddressSetView) {
        use crate::program::model::lang::ProcessorContextView as _;
        use crate::program::model::listing::ProgramContext as _;
        let mut assumption = self.mips_gp_assumption.lock().unwrap_or_else(|p| p.into_inner());
        *assumption = None;
        if !self.mips_discover_global_gp {
            return;
        }
        let label_at = |name: &str| -> Option<Address> {
            let table = Program::get_symbol_table(program)?;
            table.get_symbols_by_name(name).ok()?.into_iter().next().map(|s| s.get_address())
        };
        if let Some(address) = label_at("_mips_gp_value") {
            *assumption = Some(address);
            return;
        }
        let gp = program.get_program_context_store().read().unwrap_or_else(|p| p.into_inner()).get_register("gp");
        if let (Some(gp), false) = (gp, set.is_empty()) {
            let context = program.get_program_context_store();
            let context = context.read().unwrap_or_else(|p| p.into_inner());
            for range in context.get_register_value_address_ranges(&gp) {
                if set.contains_range(&range.min_address(), &range.max_address()) {
                    if let Some(value) = context.get_register_value(&gp, &range.min_address()).and_then(|v| v.unsigned_value()) {
                        *assumption = Some(range.min_address().space().address((value as u64 & 0xffff_ffff) as i64));
                        return;
                    }
                }
            }
        }
        let gp_label = label_at("_gp").or_else(|| label_at("_GP"));
        if gp_label.is_some() {
            *assumption = gp_label;
        }
        let Some(s1) = label_at("_gp_1") else { return };
        if assumption.as_ref() == Some(&s1) {
            *assumption = None;
            return;
        }
        if label_at("_gp_2").is_none() {
            *assumption = Some(s1);
        }
    }

    /// The processor flavor.
    pub fn flavor(&self) -> ProcessorFlavor {
        self.flavor
    }

    /// Whether `canAnalyze` of this flavor derives the option defaults from the program, by
    /// calling `super.canAnalyze`: `ArmAnalyzer.canAnalyze` (and the MIPS, RISC-V and PowerPC ones) does not, so its
    /// options keep the class defaults.
    fn derives_program_defaults(&self) -> bool {
        !matches!(self.flavor, ProcessorFlavor::Arm | ProcessorFlavor::Mips | ProcessorFlavor::Riscv | ProcessorFlavor::Loongarch | ProcessorFlavor::PowerPc | ProcessorFlavor::Sparc)
    }

    /// `RISCVAddressAnalyzer.checkForGlobalGP`: the address of the `__global_pointer$` symbol, if the program has
    /// exactly one.
    fn check_for_riscv_global_gp(&mut self, program: &dyn Program) {
        use crate::program::model::symbol::symbol_utilities::{DefaultSymbolUtilities, SymbolUtilities};
        self.gp_assumption = None;
        if let Some(symbol) =
            DefaultSymbolUtilities.get_label_or_function_symbol(program, RISCV_GLOBAL_POINTER, &mut |_| {})
        {
            self.gp_assumption = Some(symbol.get_address());
        }
    }

    /// The `gp` part of `RISCVAddressAnalyzer.flowConstants`: a function that has no `gp` value at the flow
    /// start gets the `__global_pointer$` address, set at the function's entry.
    fn assume_global_pointer(&self, program: &ProgramDB, flow_start: &Address) {
        let Some(assumption) = &self.gp_assumption else { return };
        let entry = {
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            match functions.function_containing(flow_start) {
                Some(function) => function.entry().clone(),
                None => return,
            }
        };
        let Some(gp) = Program::get_register(program, "gp") else { return };
        let Some(mut context) = Program::get_program_context(program) else { return };
        if context.get_register_value(&gp, flow_start).is_some_and(|value| value.has_value()) {
            return;
        }
        let value = crate::program::model::lang::register_value::RegisterValue::with_value(
            gp,
            assumption.offset() as u64 as u128,
        );
        // only fails for the context register
        let _ = context.set_register_value(&entry, &entry, value);
    }

    fn apply_program_defaults(&mut self, defaults: ProgramDefaults) {
        if !self.derives_program_defaults() {
            self.program_defaults_applied = true;
            return;
        }
        self.check_pointer_param_refs_option = defaults.check_pointer_param_refs;
        self.check_stored_refs_option = defaults.check_stored_refs;
        self.min_speculative_ref_address = defaults.min_speculative_ref_address;
        self.max_speculative_ref_address = defaults.max_speculative_ref_address;
        self.check_param_refs_option = defaults.check_param_refs;
        self.program_defaults_applied = true;
    }

    /// `removeUninitializedBlocks`: uninitialized memory can't have instructions with no bytes.
    /// (Byte-mapped blocks are uninitialized too, but are kept.)
    pub fn remove_uninitialized_blocks(&self, program: &ProgramDB, set: &mut AddressSet) {
        let memory = program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        for handle in memory.get_block_handles() {
            let block = handle.read().unwrap_or_else(|p| p.into_inner());
            if block.is_initialized() || block.get_type().is_mapped() {
                continue;
            }
            set.delete_range(&block.get_start(), &block.get_end());
        }
    }

    /// `findLocationsRemoveFunctionBodies`: the entry point of each function overlapping `set`
    /// goes to `locations` and its body leaves `set`; so do the addresses in `set` that are the
    /// destination of a call, and the start of each range left.
    ///
    /// # Errors
    /// [`CancelledException`] when the monitor is cancelled.
    pub fn find_locations_remove_function_bodies(
        &self,
        program: &ProgramDB,
        set: &mut AddressSet,
        locations: &mut Vec<Address>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        monitor.set_message("Finding function locations...");
        let total = set.num_addresses() as i64;
        monitor.initialize(total);

        // iterate over functions in program: add each defined function start to the list, and
        // remove the bodies from the given set of addresses
        let mut in_body_set = AddressSet::new();
        {
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            for id in functions.functions_overlapping(&*set) {
                monitor.check_cancelled()?;
                if let Some(function) = functions.function(id) {
                    locations.push(function.entry().clone());
                    in_body_set.add_set(function.body());
                }
            }
        }
        monitor.set_progress(total - in_body_set.num_addresses() as i64);
        set.delete_set(&in_body_set);

        // set now has stuff in it that isn't in a recorded function body
        let mut out_of_body_set = AddressSet::new();
        {
            let references = program.get_reference_store();
            let references = references.read().unwrap_or_else(|p| p.into_inner());
            for range in set.address_ranges() {
                for address in references.destination_addresses(range.min_address(), range.max_address()) {
                    monitor.check_cancelled()?;
                    if references.references_to(address).iter().any(|reference| reference.reference_type().is_call()) {
                        locations.push(address.clone());
                        out_of_body_set.add_address(address);
                        // could subtract all local non-call flows from the set, but might be
                        // extra work...
                    }
                }
            }
        }
        monitor.increment_progress(out_of_body_set.num_addresses() as i64);
        set.delete_set(&out_of_body_set);

        // now iterate over individual address ranges, and use first address as a start
        let mut out_of_body_set = AddressSet::new();
        for range in set.address_ranges() {
            monitor.check_cancelled()?;
            locations.push(range.min_address().clone());
            out_of_body_set.add_address(range.min_address());
        }
        monitor.increment_progress(out_of_body_set.num_addresses() as i64);
        set.delete_set(&out_of_body_set);
        Ok(())
    }

    /// `analyzeSet`: analyze all addresses in `todo_set`, the addresses that are not in
    /// functions, starting at the instruction at or after the lowest address each time.
    ///
    /// # Errors
    /// [`CancelledException`] when the monitor is cancelled.
    pub fn analyze_set(
        &self,
        program: &dyn Program,
        todo_set: &mut AddressSet,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(()) };
        let total_num_addresses = todo_set.num_addresses() as i64;
        monitor.initialize(total_num_addresses);

        // iterate over all new instructions, evaluating each operand
        let mut count: i64 = 0;
        while let Some(min) = todo_set.min_address() {
            monitor.check_cancelled()?;
            if count % Self::NOTIFICATION_INTERVAL == 0 {
                monitor.set_progress(total_num_addresses - todo_set.num_addresses() as i64);
            }
            count += 1;

            // find the next instruction starting at the minimum addr in the set
            let (instruction_at, instruction_after) = {
                let listing = db.get_listing_store();
                let listing = listing.read().unwrap_or_else(|p| p.into_inner());
                let at = listing.instruction_at(&min).map(|id| listing.record(id).address().clone());
                let after = listing.instruction_after(&min).map(|id| listing.record(id).address().clone());
                (at, after)
            };
            let start = match instruction_at {
                Some(start) => start,
                None => {
                    // no instr at min address, find the next after
                    let Some(next) = instruction_after else { break }; // no more to do
                    // the instruction after could land outside the set, but that will only
                    // happen once, then the search will start again inside the set
                    if !todo_set.contains(&next) {
                        todo_set.delete_from_min(&next);
                        continue;
                    }
                    next
                }
            };

            let result_set = self.analyze_location(program, &start, Some(&*todo_set), monitor)?;
            // if the first instruction found in todoSet was past the beginning of the todoSet,
            // there will be no instructions before start
            if Some(&start) != todo_set.min_address().as_ref() {
                // delete all addresses up to the start from the todo set
                todo_set.delete_from_min(&start);
            }
            // now get rid of all the instructions that were analyzed
            todo_set.delete_set(&result_set);

            // make sure todoSet removes start address if no results
            if result_set.is_empty() {
                todo_set.delete_range(&start, &start);
            }
        }
        Ok(())
    }

    /// `flowConstants`: actually use the evaluator to flow the constants from `flow_start`,
    /// restricted to `flow_set`. Returns the instructions that were followed.
    ///
    /// # Errors
    /// [`CancelledException`] when the monitor is cancelled.
    pub fn flow_constants(
        &self,
        program: &std::sync::Arc<ProgramDB>,
        flow_start: &Address,
        flow_set: Option<&dyn AddressSetView>,
        sym_eval: &mut SymbolicPropogator,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        let mut flow_start = flow_start.clone();
        let mut flow_set = flow_set;
        let mut mips_function_entry = None;
        if self.flavor == ProcessorFlavor::Mips {
            // `MipsAddressAnalyzer.flowConstants`: flow from the function's entry, with `gp` assumed
            // to be the value the functions seen so far agree on; the flow set is not restricted
            let entry = {
                let functions = program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                functions.function_containing(&flow_start).map(|f| f.entry().clone())
            };
            if let Some(entry) = entry {
                flow_start = entry.clone();
                self.set_mips_gp_context(program, &entry);
                mips_function_entry = Some(entry);
            }
            flow_set = None;
        }
        let flow_start = &flow_start;
        if self.flavor == ProcessorFlavor::Riscv {
            self.assume_global_pointer(program, flow_start);
            // `RISCVAddressAnalyzer.flowConstants` calls `flowConstants(flowStart, null, ...)`: the flow is
            // not restricted to the function body, so it follows a tail `jr` into a PLT stub that is no
            // function and applies the call effects of the stub's jump to the imported function there
            flow_set = None;
        }
        let mut eval = ConstantPropagationContextEvaluator::new(program.clone(), monitor);
        eval = if self.flavor == ProcessorFlavor::PowerPc {
            let starting_r2 = self.ppc_lookup_r2(program, flow_start);
            eval.with_ppc(
                sym_eval.encountered_branch_handle(),
                self.ppc_propagate_r2,
                self.ppc_propagate_r30,
                self.ppc_mark_dual,
                starting_r2,
            )
        } else if self.flavor == ProcessorFlavor::Mips {
            eval.with_mips(
                mips_function_entry,
                self.mips_gp_assumption.clone(),
                self.mips_assume_t9_entry,
                self.mips_discover_global_gp,
            )
        } else if self.flavor == ProcessorFlavor::Arm {
            eval.with_arm(sym_eval.encountered_branch_handle())
        } else if self.flavor == ProcessorFlavor::Loongarch {
            eval.with_loongarch(flow_start.clone())
        } else if self.flavor == ProcessorFlavor::Sparc {
            eval.with_sparc(self.sparc_o7_call_return_analysis)
        } else {
            eval.with_checks(self.flavor.checks())
        }
            .set_trust_writable_memory(self.trust_write_mem_option)
            .set_min_speculative_offset(self.min_speculative_ref_address)
            .set_max_speculative_offset(self.max_speculative_ref_address)
            .set_min_store_load_offset(self.min_store_load_ref_address)
            .set_create_complex_data_from_pointers(self.create_complex_data_from_pointers);
        let mut result = sym_eval.flow_constants(flow_start, flow_set, &mut eval, true, monitor)?;
        result.add_set(&eval.mips_covered_set());
        Ok(result)
    }

    /// `PowerPCAddressAnalyzer.lookupR2`: the value of `r2` at the start of the flow, when `Propagate r2 register
    /// value` is on and the program gave `r2` one there (`findR2Value` finds one only for a PEF image, which is not
    /// loaded here).
    fn ppc_lookup_r2(&self, program: &ProgramDB, flow_start: &Address) -> Option<i128> {
        use crate::program::model::listing::ProgramContext as _;
        if !self.ppc_propagate_r2 {
            return None;
        }
        let context = program.get_program_context_store();
        let context = context.read().unwrap_or_else(|p| p.into_inner());
        let r2 = context.get_register("r2")?;
        context.get_value(&r2, flow_start, false)
    }

    /// `PowerPCAddressAnalyzer.getDefaultPropagateR2Option`: a 64-bit ELF image.
    fn ppc_default_propagate_r2(program: &dyn Program) -> bool {
        use crate::app::util::opinion::elf_loader::ElfLoader;
        let Some(db) = program.as_program_db() else { return false };
        ElfLoader::is_elf_program(program) && db.get_language().get_language_description().get_size() == 64
    }

    /// `PowerPCAddressAnalyzer.getDefaultPropagateR30Option`: a 32-bit ELF image whose loader made `__DT_PPC_GOT`
    /// (the V1.0 ABI relocatable PIC code that uses `r30` as the GOT pointer).
    fn ppc_default_propagate_r30(program: &dyn Program) -> bool {
        use crate::app::util::opinion::elf_loader::ElfLoader;
        let Some(db) = program.as_program_db() else { return false };
        ElfLoader::is_elf_program(program)
            && db.get_language().get_language_description().get_size() == 32
            && program
                .get_symbol_table()
                .and_then(|table| table.get_symbols_by_name("__DT_PPC_GOT").ok())
                .is_some_and(|symbols| !symbols.is_empty())
    }

    /// The `gp` part of `MipsAddressAnalyzer.flowConstants`: the entry of the function gets the
    /// assumed `gp` as context when it has none.
    fn set_mips_gp_context(&self, program: &ProgramDB, entry: &Address) {
        use crate::program::model::listing::ProgramContext as _;
        let Some(assumption) = self.mips_gp_assumption.lock().unwrap_or_else(|p| p.into_inner()).clone() else {
            return;
        };
        let context = program.get_program_context_store();
        let mut context = context.write().unwrap_or_else(|p| p.into_inner());
        let Some(gp) = context.get_register("gp") else { return };
        if context.get_value(&gp, entry, false).is_none() {
            let _ = context.set_value(&gp, entry, entry, Some(i128::from(assumption.offset())));
        }
    }

    /// `createData`: undefined data of `size` bytes at `address`, unless something is already
    /// there that is more than that.
    pub fn create_data(&self, program: &ProgramDB, address: &Address, size: i32) {
        Self::create_data_at(program, address, size);
    }

    /// `createData` without the analyzer: the method uses none of its state.
    pub fn create_data_at(program: &ProgramDB, address: &Address, size: i32) {
        if !(1..=8).contains(&size) {
            return;
        }
        let listing = program.get_listing_store();
        let mut listing = listing.write().unwrap_or_else(|p| p.into_inner());
        if !listing.is_undefined(address, address) {
            let Some(data) = listing.defined_data_at(address) else { return };
            if !(data.data_type().is_default_data_type() || data.data_type().is_undefined_type()) {
                return;
            }
            if data.length() as i32 >= size {
                return;
            }
            listing.clear_code_units(address, address);
        }
        let memory = program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        // don't care if it fails; we tried
        let _ = listing.create_data(&*memory, address.clone(), get_undefined_data_type(size), -1);
    }
}

impl Default for ConstantPropagationAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for ConstantPropagationAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// `canAnalyze`: the generic analyzer runs on every processor no specific analyzer claimed;
    /// a specific one on its own processor.
    fn can_analyze(&self, program: &dyn Program) -> bool {
        let Some(db) = program.as_program_db() else { return false };
        // a language decoded without a description has no processor to have been claimed
        let processor = db.get_language().processor_name();
        match (self.flavor, processor) {
            (ProcessorFlavor::Basic, processor) => !processor.is_some_and(|name| is_claimed_processor(&name)),
            (other, processor) => processor.is_some_and(|name| name == other.processor_name()),
        }
    }

    fn register_options(&self, options: &mut dyn Options, program: &dyn Program) {
        // the values canAnalyze would have left in the fields
        let mut fields = self.snapshot();
        if !self.program_defaults_applied && self.derives_program_defaults() {
            if let Some(db) = program.as_program_db() {
                fields.apply(ProgramDefaults::of(db));
            }
        }
        options.register_option(Self::OPTION_NAME, Box::new(fields.check_param_refs), None, Self::OPTION_DESCRIPTION);
        options.register_option(
            Self::STORED_OPTION_NAME,
            Box::new(fields.check_stored_refs),
            None,
            Self::STORED_OPTION_DESCRIPTION,
        );
        options.register_option(
            Self::TRUST_WRITEMEM_OPTION_NAME,
            Box::new(self.trust_write_mem_option),
            None,
            Self::TRUST_WRITEMEM_OPTION_DESCRIPTION,
        );
        options.register_option(
            Self::CREATE_COMPLEX_DATA_FROM_POINTERS_OPTION_NAME,
            Box::new(self.create_complex_data_from_pointers),
            None,
            Self::CREATE_COMPLEX_DATA_FROM_POINTERS_OPTION_DESCRIPTION,
        );
        options.register_option(
            Self::POINTER_PARAM_OPTION_NAME,
            Box::new(fields.check_pointer_param_refs),
            None,
            Self::POINTER_PARAM_OPTION_DESCRIPTION,
        );
        options.register_option(
            Self::MAX_THREAD_COUNT_OPTION_NAME,
            Box::new(self.max_thread_count),
            None,
            Self::MAX_THREAD_COUNT_OPTION_DESCRIPTION,
        );
        options.register_option(
            Self::MIN_KNOWN_REFADDRESS_OPTION_NAME,
            Box::new(self.min_store_load_ref_address),
            None,
            Self::MIN_KNOWN_REFADDRESS_OPTION_DESCRIPTION,
        );
        options.register_option(
            Self::MIN_SPECULATIVE_REFADDRESS_OPTION_NAME,
            Box::new(fields.min_speculative_ref_address),
            None,
            Self::MIN_SPECULATIVE_REFADDRESS_OPTION_DESCRIPTION,
        );
        options.register_option(
            Self::MAX_SPECULATIVE_REFADDRESS_OPTION_NAME,
            Box::new(fields.max_speculative_ref_address),
            None,
            Self::MAX_SPECULATIVE_REFADDRESS_OPTION_DESCRIPTION,
        );
        if self.flavor == ProcessorFlavor::PowerPc {
            options.register_option(
                Self::PPC_CHECK_NIBBLE_OPTION_NAME,
                Box::new(self.ppc_check_high_nibble),
                None,
                "",
            );
            options.register_option(
                Self::PPC_MARK_DUAL_OPTION_NAME,
                Box::new(self.ppc_mark_dual),
                None,
                Self::PPC_MARK_DUAL_OPTION_DESCRIPTION,
            );
            options.register_option(
                Self::PPC_PROPAGATE_R2_OPTION_NAME,
                Box::new(Self::ppc_default_propagate_r2(program)),
                None,
                Self::PPC_PROPAGATE_R2_OPTION_DESCRIPTION,
            );
            options.register_option(
                Self::PPC_PROPAGATE_R30_OPTION_NAME,
                Box::new(Self::ppc_default_propagate_r30(program)),
                None,
                Self::PPC_PROPAGATE_R30_OPTION_DESCRIPTION,
            );
        }
        if self.flavor == ProcessorFlavor::Sparc {
            options.register_option(
                Self::SPARC_O7_CALLRETURN_OPTION_NAME,
                Box::new(self.sparc_o7_call_return_analysis),
                None,
                Self::SPARC_O7_CALLRETURN_OPTION_DESCRIPTION,
            );
        }
        if self.flavor == ProcessorFlavor::Mips {
            options.register_option(
                Self::MIPS_ASSUME_T9_ENTRY_OPTION_NAME,
                Box::new(self.mips_assume_t9_entry),
                None,
                Self::MIPS_ASSUME_T9_ENTRY_OPTION_DESCRIPTION,
            );
            options.register_option(
                Self::MIPS_RECOVER_GP_OPTION_NAME,
                Box::new(self.mips_discover_global_gp),
                None,
                Self::MIPS_RECOVER_GP_OPTION_DESCRIPTION,
            );
        }
    }

    fn options_changed(&mut self, options: &dyn Options, program: &dyn Program) {
        if !self.program_defaults_applied {
            if let Some(db) = program.as_program_db() {
                self.apply_program_defaults(ProgramDefaults::of(db));
            }
        }
        self.check_param_refs_option = options.get_boolean(Self::OPTION_NAME, self.check_param_refs_option);
        self.check_pointer_param_refs_option =
            options.get_boolean(Self::POINTER_PARAM_OPTION_NAME, self.check_pointer_param_refs_option);
        self.check_stored_refs_option = options.get_boolean(Self::STORED_OPTION_NAME, self.check_stored_refs_option);
        self.trust_write_mem_option = options.get_boolean(Self::TRUST_WRITEMEM_OPTION_NAME, self.trust_write_mem_option);
        self.create_complex_data_from_pointers = options.get_boolean(
            Self::CREATE_COMPLEX_DATA_FROM_POINTERS_OPTION_NAME,
            self.create_complex_data_from_pointers,
        );
        self.max_thread_count = options.get_int(Self::MAX_THREAD_COUNT_OPTION_NAME, self.max_thread_count);
        self.min_store_load_ref_address =
            options.get_long(Self::MIN_KNOWN_REFADDRESS_OPTION_NAME, self.min_store_load_ref_address);
        self.min_speculative_ref_address =
            options.get_long(Self::MIN_SPECULATIVE_REFADDRESS_OPTION_NAME, self.min_speculative_ref_address);
        self.max_speculative_ref_address =
            options.get_long(Self::MAX_SPECULATIVE_REFADDRESS_OPTION_NAME, self.max_speculative_ref_address);
        if self.flavor == ProcessorFlavor::PowerPc {
            self.ppc_check_high_nibble = options.get_boolean(Self::PPC_CHECK_NIBBLE_OPTION_NAME, self.ppc_check_high_nibble);
            self.ppc_mark_dual = options.get_boolean(Self::PPC_MARK_DUAL_OPTION_NAME, self.ppc_mark_dual);
            self.ppc_propagate_r2 = options.get_boolean(Self::PPC_PROPAGATE_R2_OPTION_NAME, self.ppc_propagate_r2);
            self.ppc_propagate_r30 = options.get_boolean(Self::PPC_PROPAGATE_R30_OPTION_NAME, self.ppc_propagate_r30);
            self.ppc_options_applied = true;
        }
        if self.flavor == ProcessorFlavor::Sparc {
            self.sparc_o7_call_return_analysis =
                options.get_boolean(Self::SPARC_O7_CALLRETURN_OPTION_NAME, self.sparc_o7_call_return_analysis);
        }
        if self.flavor == ProcessorFlavor::Mips {
            self.mips_assume_t9_entry =
                options.get_boolean(Self::MIPS_ASSUME_T9_ENTRY_OPTION_NAME, self.mips_assume_t9_entry);
            self.mips_discover_global_gp =
                options.get_boolean(Self::MIPS_RECOVER_GP_OPTION_NAME, self.mips_discover_global_gp);
        }
    }

    /// `added`: flow constants from every function entry point in `set` (and from the call
    /// destinations and range starts of the code in `set` that is in no function), then through
    /// whatever is left.
    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(false) };
        if !self.program_defaults_applied {
            self.apply_program_defaults(ProgramDefaults::of(db));
        }
        if self.flavor == ProcessorFlavor::PowerPc && !self.ppc_options_applied {
            // the options were never read (a headless import): the fields take the values `registerOptions` registers
            self.ppc_propagate_r2 = Self::ppc_default_propagate_r2(program);
            self.ppc_propagate_r30 = Self::ppc_default_propagate_r30(program);
            self.ppc_options_applied = true;
        }
        if self.flavor == ProcessorFlavor::Riscv {
            // check for the __global_pointer$ symbol to see what the global gp value should be
            self.check_for_riscv_global_gp(db);
        }

        if self.flavor == ProcessorFlavor::Mips {
            self.check_for_global_gp(db, set);
        }

        let mut unanalyzed_set = AddressSet::from_set(set);
        self.remove_uninitialized_blocks(db, &mut unanalyzed_set);

        // first split out all the function locations, make those the starts; remove those from
        // the bodies from the given set of addresses
        let mut locations = Vec::new();
        self.find_locations_remove_function_bodies(db, &mut unanalyzed_set, &mut locations, monitor)?;
        // Java keeps the locations in a `HashSet<Address>` and its thread pool takes them in
        // that set's iteration order, which decides which flows are skipped below.
        let locations = java_hash_set_order(locations);

        monitor.initialize(locations.len() as i64);
        if !locations.is_empty() {
            monitor.set_message(&self.base.get_name().to_string());
            // runParallelAddressAnalysis -> runAddressAnalysis. Java queues the locations on a
            // thread pool with `maxThreadCount` (2) flows in progress, and a flow whose start is
            // already in the union of the flows that finished earlier is skipped. Which flows
            // have finished when another one starts is a race, so it is modelled
            // deterministically: locations go in `HashSet` iteration order, a worker takes the
            // next location as soon as it is free, and a flow takes as long as the number of
            // addresses it visited (a location with no instruction, or one already covered, takes
            // none). A flow that ran from a no-return call (still unmarked CALL_RETURN at this
            // point) into the next function therefore is still running while the workers get
            // through the short flows queued behind it, so it cannot stand in for them (each
            // function's own register state, MIPS gp and t9, is what they compute); it does cover
            // the entries queued after it finishes: skipped entries never set their own `t9`
            // context, which is what stock's chained `__*v*` leaf functions show.
            let workers = self.max_thread_count.max(1) as usize;
            // when each worker is free again
            let mut free_at = vec![0u64; workers];
            // flows that have not finished yet, with the time they do
            let mut running: Vec<(u64, AddressSet)> = Vec::new();
            let mut analyzed = AddressSet::new();
            for location in &locations {
                monitor.check_cancelled()?;
                let (worker, start) = free_at.iter().copied().enumerate().min_by_key(|&(_, t)| t).unwrap_or((0, 0));
                // flows that have finished before this one starts
                let mut index = 0;
                while index < running.len() {
                    if running[index].0 <= start {
                        let (_, finished) = running.remove(index);
                        analyzed.add_set(&finished);
                    } else {
                        index += 1;
                    }
                }
                if analyzed.contains(location) {
                    monitor.increment_progress(1);
                    continue;
                }
                let result = self.analyze_location(db, location, None, monitor)?;
                let end = start + result.num_addresses();
                free_at[worker] = end;
                running.push((end, result));
                monitor.increment_progress(1);
            }
            for (_, result) in &running {
                analyzed.add_set(result);
            }
            // get rid of any reached addresses
            unanalyzed_set.delete_set(&analyzed);
        }

        // now slog through the rest single threaded
        if !unanalyzed_set.is_empty() {
            self.analyze_set(db, &mut unanalyzed_set, monitor)?;
        }
        Ok(true)
    }

    /// `analyzeLocation`: flow constants from `start` (from the entry point of the function that
    /// contains it), restricted to the function's body if it has more than one address, else to
    /// `set`. Returns the addresses actually flowed to.
    fn analyze_location(
        &self,
        program: &dyn Program,
        start: &Address,
        set: Option<&AddressSet>,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        monitor.check_cancelled()?;
        let Some(db) = program.as_program_db() else { return Ok(AddressSet::new()) };

        // get the function body
        let has_instruction = {
            let listing = db.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            listing.instruction_at(start).is_some()
        };
        if !has_instruction {
            return Ok(AddressSet::new());
        }

        let mut flow_start = start.clone();
        let mut flow_set: Option<AddressSet> = set.cloned();
        {
            let functions = db.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            if let Some(function) = functions.function_containing(start) {
                // don't override flow set if only one address
                if function.body().num_addresses() > 1 {
                    flow_set = Some(function.body().clone());
                }
                flow_start = function.entry().clone();
            }
        }

        let shared = std::sync::Arc::new(db.shared_handle());
        let mut sym_eval = SymbolicPropogator::with_options(shared.clone(), false);
        sym_eval.set_param_ref_check(self.check_param_refs_option);
        sym_eval.set_param_pointer_ref_check(self.check_pointer_param_refs_option);
        sym_eval.set_return_ref_check(self.check_param_refs_option);
        sym_eval.set_stored_ref_check(self.check_stored_refs_option);

        // follow all flows building up context; use context to fill out addresses on certain
        // instructions
        self.flow_constants(&shared, &flow_start, flow_set.as_ref().map(|s| s as &dyn AddressSetView), &mut sym_eval, monitor)
    }
}

/// The option fields `canAnalyze` and `registerOptions` work on, copied so `registerOptions`
/// (which takes `&self`) can apply the program's defaults to a copy.
struct OptionFields {
    check_param_refs: bool,
    check_pointer_param_refs: bool,
    check_stored_refs: bool,
    min_speculative_ref_address: i64,
    max_speculative_ref_address: i64,
}

impl OptionFields {
    fn apply(&mut self, defaults: ProgramDefaults) {
        self.check_param_refs = defaults.check_param_refs;
        self.check_pointer_param_refs = defaults.check_pointer_param_refs;
        self.check_stored_refs = defaults.check_stored_refs;
        self.min_speculative_ref_address = defaults.min_speculative_ref_address;
        self.max_speculative_ref_address = defaults.max_speculative_ref_address;
    }
}

impl ConstantPropagationAnalyzer {
    fn snapshot(&self) -> OptionFields {
        OptionFields {
            check_param_refs: self.check_param_refs_option,
            check_pointer_param_refs: self.check_pointer_param_refs_option,
            check_stored_refs: self.check_stored_refs_option,
            min_speculative_ref_address: self.min_speculative_ref_address,
            max_speculative_ref_address: self.max_speculative_ref_address,
        }
    }
}

#[cfg(test)]
mod tests;

/// The order Java's `HashSet<Address>` iterates `locations` in: insertion order inside a bucket,
/// buckets in index order, the table sized as `HashMap` grows it (16, doubled while more than
/// three quarters full). `GenericAddress.hashCode` is `(spaceHash << 16) ^ (hi ^ lo)` with
/// `GenericAddressSpace.computeHashCode` = `name.hashCode() ^ type`; duplicates keep their first
/// position.
fn java_hash_set_order(locations: Vec<Address>) -> Vec<Address> {
    fn string_hash(name: &str) -> i32 {
        name.encode_utf16().fold(0i32, |h, c| h.wrapping_mul(31).wrapping_add(c as i32))
    }
    fn hash(address: &Address) -> i32 {
        let space = address.space();
        let space_hash = string_hash(space.name()) ^ space.space_type() as i32;
        let offset = address.offset();
        (space_hash << 16) ^ ((offset >> 32) as i32 ^ offset as i32)
    }
    let mut unique: Vec<Address> = Vec::with_capacity(locations.len());
    let mut seen = HashSet::new();
    for location in locations {
        if seen.insert(location.clone()) {
            unique.push(location);
        }
    }
    let mut capacity = 16usize;
    while unique.len() * 4 > capacity * 3 {
        capacity *= 2;
    }
    let mut keyed: Vec<(usize, Address)> = unique
        .into_iter()
        .map(|address| {
            let h = hash(&address) as u32;
            (((h ^ (h >> 16)) as usize) & (capacity - 1), address)
        })
        .collect();
    keyed.sort_by_key(|(bucket, _)| *bucket); // stable: insertion order within a bucket
    keyed.into_iter().map(|(_, address)| address).collect()
}
