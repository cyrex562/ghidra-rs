//! Port of `ghidra.app.plugin.core.analysis.SparcEarlyAddressAnalyzer` (from the Sparc processor module).
//!
//! It is a `SparcAnalyzer` (so it claims the `Sparc` processor, is named `Sparc Constant Reference Analyzer` and
//! shares its `Call/Return o7 check` option) that runs right after disassembly and does not propagate constants:
//! it catches the calls whose delay slot sets the `o7` link register to something other than a constant (a
//! `restore`), and gives them the `CALL_RETURN` flow override, so the code after such a call is not followed as the
//! call's fall-through (the callee returns to the caller's caller).

use crate::app::plugin::core::analysis::constant_propagation_analyzer::{ConstantPropagationAnalyzer, ProcessorFlavor};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::lang::Language;
use crate::program::model::listing::{FlowOverride, Instruction, Program, ProgramContext};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The `Sparc` early address analyzer.
pub struct SparcEarlyAddressAnalyzer {
    inner: ConstantPropagationAnalyzer,
    /// `SparcAnalyzer.o7CallReturnAnalysis`.
    o7_call_return_analysis: bool,
}

impl SparcEarlyAddressAnalyzer {
    /// `SparcEarlyAddressAnalyzer()`: a `SparcAnalyzer` whose priority is moved to right after disassembly.
    pub fn new() -> Self {
        let mut inner = ConstantPropagationAnalyzer::for_flavor(ProcessorFlavor::Sparc);
        // analysis should happen right after disassembly
        inner.base_mut().set_priority(AnalysisPriority::disassembly());
        SparcEarlyAddressAnalyzer { inner, o7_call_return_analysis: true }
    }
}

impl Default for SparcEarlyAddressAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for SparcEarlyAddressAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        self.inner.base()
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        self.inner.base_mut()
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        self.inner.can_analyze(program)
    }

    fn register_options(&self, options: &mut dyn Options, program: &dyn Program) {
        self.inner.register_options(options, program);
    }

    fn options_changed(&mut self, options: &dyn Options, program: &dyn Program) {
        self.inner.options_changed(options, program);
        self.o7_call_return_analysis = options.get_boolean(
            ConstantPropagationAnalyzer::SPARC_O7_CALLRETURN_OPTION_NAME,
            self.o7_call_return_analysis,
        );
    }

    /// `added`: every call of `set` that has a fall-through and whose p-code writes `o7` from a non-constant gets
    /// the `CALL_RETURN` flow override.
    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        _monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        if !self.o7_call_return_analysis {
            return Ok(true);
        }
        let Some(db) = program.as_program_db() else { return Ok(true) };
        let link_address = {
            let context = db.get_program_context_store();
            let context = context.read().unwrap_or_else(|p| p.into_inner());
            context.get_register("o7").map(|register| register.address().clone())
        };
        let Some(link_address) = link_address else { return Ok(true) };

        let unanalyzed_set = AddressSet::from_set(set);
        let memory = db.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        let language = db.get_language().clone();
        let factory = SleighLanguage::get_address_factory(&language);
        let listing = db.get_listing_store();
        let mut listing = listing.write().unwrap_or_else(|p| p.into_inner());
        let mut to_override: Vec<Address> = Vec::new();
        for address in instruction_addresses(&listing, &unanalyzed_set) {
            let Some(id) = listing.instruction_at(&address) else { continue };
            let Some(instruction) = listing.to_instruction(id, &*memory, None, factory.clone()) else { continue };
            if !instruction.get_flow_type().is_call() || !instruction.has_fallthrough() {
                continue;
            }
            for op in instruction.get_pcode() {
                let Some(output) = op.get_output() else { continue };
                if *output.get_address() != link_address {
                    continue;
                }
                if op.get_input(0).is_some_and(|input| input.is_constant()) {
                    continue; // this is just assigning the return value after the call
                }
                to_override.push(address.clone());
                break;
            }
        }
        for address in to_override {
            if let Some(id) = listing.instruction_at(&address) {
                listing.set_flow_override(id, FlowOverride::CallReturn, &*memory);
            }
        }
        Ok(true)
    }
}

/// The addresses of the instructions of `set`, ascending (`Listing.getInstructions(set, true)`).
fn instruction_addresses(
    listing: &crate::program::database::code::listing_store::ListingStore,
    set: &AddressSet,
) -> Vec<Address> {
    let mut addresses = Vec::new();
    for range in set.address_ranges() {
        let mut next = listing.instruction_at(&range.min_address()).or_else(|| listing.instruction_after(&range.min_address()));
        while let Some(id) = next {
            let address = listing.record(id).address().clone();
            if address > *range.max_address() {
                break;
            }
            addresses.push(address.clone());
            next = listing.instruction_after(&address);
        }
    }
    addresses
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_named_for_its_processor_and_claims_it() {
        let analyzer = SparcEarlyAddressAnalyzer::new();
        assert_eq!(analyzer.base().get_name().to_string(), "Sparc Constant Reference Analyzer");
        assert!(crate::app::plugin::core::analysis::constant_propagation_analyzer::is_claimed_processor("Sparc"));
    }

    #[test]
    fn it_runs_right_after_disassembly() {
        let analyzer = SparcEarlyAddressAnalyzer::new();
        assert_eq!(*analyzer.base().get_priority(), AnalysisPriority::disassembly());
    }
}
