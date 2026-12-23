//! Port of `ghidra.app.plugin.core.analysis.ArmSymbolAnalyzer` ("ARM Symbol"): "Analyze bytes for
//! Thumb symbols and shift -1 as necessary."
//!
//! ARM marks Thumb code by setting the low bit of its address: a loader that takes a symbol, entry
//! point or function address straight from the file (the PE loader's `entry` label, its TLS
//! callbacks, the exports of an ARM DLL) leaves the symbol at an odd address inside an executable
//! block. For every primary symbol at such an address this analyzer moves the function there, every
//! symbol and the external entry point one byte down to the real (even) address, and sets `TMode` to
//! `1` there when nothing has been disassembled yet, so the code disassembles as Thumb.
//!
//! It runs at four priorities before `FORMAT_ANALYSIS`, right before the no-return analyzer, so
//! the shifted symbols exist when code is disassembled.

use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::lang::Language;
use crate::program::model::listing::Program;
use crate::program::model::mem::Memory;
use crate::program::model::symbol::{SourceType, Symbol, SymbolTable};
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;
use std::sync::Arc;

/// The analyzer. Port of `ArmSymbolAnalyzer`.
pub struct ArmSymbolAnalyzer {
    base: AbstractAnalyzerBase,
}

impl ArmSymbolAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "ARM Symbol";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Analyze bytes for Thumb symbols and shift -1 as necessary.";
    /// `Processor.findOrPossiblyCreateProcessor("ARM")`.
    pub const PROCESSOR_NAME: &'static str = "ARM";

    /// `ArmSymbolAnalyzer()`: a byte analyzer, on by default, four priorities before
    /// `FORMAT_ANALYSIS` ("run right before the NoReturn Analyzer").
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_priority(AnalysisPriority::format_analysis().before().before().before().before());
        base.set_default_enablement(true);
        ArmSymbolAnalyzer { base }
    }

    /// `moveFunction`: the function at the odd `address` is removed (with any at `new_address`) and
    /// a default-named function with the single-address body `new_address` created in its place.
    fn move_function(program: &ProgramDB, address: &Address, new_address: &Address) {
        if crate::app::cmd::function::create_function_cmd::function_at(program, address).is_none() {
            return;
        }
        // make sure no function at current and new location; can't change primary if it is there
        program.remove_function(address);
        program.remove_function(new_address);

        let body = crate::program::model::address::AddressSet::from_address(new_address.clone());
        if let Err(e) = program.create_function("", new_address, &body, SourceType::Default) {
            Msg::error("ArmSymbolAnalyzer", &format!("Error creating function: {e}"));
        }
    }

    /// `moveSymbols`: the primary symbol and every other symbol at `address` are recreated at
    /// `new_address` with their names and sources, and the originals deleted. A primary symbol that
    /// is absent or `DEFAULT` leaves everything where it is.
    fn move_symbols(program: &ProgramDB, address: &Address, new_address: &Address) {
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
        let Ok(Some(primary)) = SymbolTable::get_primary_symbol(&*symbols, address) else { return };
        if primary.get_source() == SourceType::Default {
            return;
        }

        Self::create_label(&mut symbols, new_address, &primary.get_name(), primary.get_source());

        let all = SymbolTable::get_symbols(&*symbols, address).unwrap_or_default();
        for s in all {
            if s.get_id() != primary.get_id() {
                Self::create_label(&mut symbols, new_address, &s.get_name(), s.get_source());
                symbols.delete_symbol(s.get_id());
            }
        }
        symbols.delete_symbol(primary.get_id());
    }

    fn create_label(
        symbols: &mut crate::program::database::symbol::symbol_manager::SymbolManagerDB,
        address: &Address,
        name: &str,
        source: SourceType,
    ) {
        // the name came from an existing symbol, so the name should be valid
        let _ = SymbolTable::create_label(symbols, address, name, source);
    }

    /// `updateEntryPoint`.
    fn update_entry_point(program: &ProgramDB, address: &Address, new_address: &Address) {
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
        if SymbolTable::is_external_entry_point(&*symbols, address).unwrap_or(false) {
            // remove old entry point and add new one
            let _ = SymbolTable::remove_external_entry_point(&mut *symbols, address);
            let _ = SymbolTable::add_external_entry_point(&mut *symbols, new_address);
        }
    }

    /// `setTModeRegister`: Thumb mode at `new_address` while it is still undefined data.
    fn set_tmode_register(program: &ProgramDB, new_address: &Address) {
        let Some(tmode) = Program::get_register(program, "TMode") else { return };
        let undefined = {
            let handles = ProgramHandles::of(program);
            let view = handles.lock();
            view.memory_contains(new_address)
                && view.instruction_containing(new_address).is_none()
                && view.data_containing(new_address).is_none()
        };
        if !undefined {
            return;
        }
        let Some(mut context) = Program::get_program_context(program) else { return };
        if let Err(e) = context.set_register_value(new_address, new_address, RegisterValue::with_value(tmode, 1)) {
            Msg::error("ArmSymbolAnalyzer", &format!("Unexpected Error: {e:?}"));
        }
    }
}

impl Default for ArmSymbolAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for ArmSymbolAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// The program is of the `ARM` processor and has the `TMode` register.
    fn can_analyze(&self, program: &dyn Program) -> bool {
        let Some(db) = program.as_program_db() else { return false };
        db.get_language().processor_name().is_some_and(|name| name == Self::PROCESSOR_NAME)
            && program.get_register("TMode").is_some()
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        monitor.set_message("ARM/Thumb symbol analyzer");
        let Some(db) = program.as_program_db() else { return Ok(false) };

        // the primary symbols of `set`, taken first: the loop moves them
        let candidates: Vec<Arc<dyn Symbol>> = {
            let symbols = db.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            let mut it = SymbolTable::get_all_symbols(&*symbols, false);
            let mut out = Vec::new();
            while let Some(symbol) = it.next_symbol() {
                if symbol.is_primary() && set.contains(&symbol.get_address()) {
                    out.push(symbol);
                }
            }
            out
        };

        for symbol in candidates {
            if monitor.is_cancelled() {
                break;
            }
            let address = symbol.get_address();
            if !address.is_memory_address() {
                continue;
            }

            let in_execute_block = Program::get_memory(db)
                .and_then(|memory| memory.get_block(&address))
                .is_some_and(|block| block.is_execute());
            if !in_execute_block {
                continue;
            }

            // check if last bit is set to indicate Thumb
            if address.offset() & 0x01 != 0x01 {
                continue;
            }

            let Ok(new_address) = address.add(-1) else { continue };
            Self::move_function(db, &address, &new_address);
            Self::move_symbols(db, &address, &new_address);
            Self::update_entry_point(db, &address, &new_address);
            Self::set_tmode_register(db, &new_address);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{
        at, external_entry, function_entries, label, program_of_language, run_added, Block,
    };
    use crate::app::services::analyzer::Analyzer;
    use crate::program::model::listing::ProgramContext;

    fn arm_program(test: &str) -> Option<ProgramDB> {
        // two Thumb `bx lr`s and a data block
        program_of_language(
            test,
            "ARM:LE:32:v8",
            &[
                Block { name: ".text", start: 0x1000, bytes: &[0x70, 0x47, 0x70, 0x47, 0, 0, 0, 0], execute: true },
                Block { name: ".data", start: 0x2000, bytes: &[0; 8], execute: false },
            ],
        )
    }

    fn symbol_names_at(program: &ProgramDB, offset: i64) -> Vec<String> {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        SymbolTable::get_symbols(&*symbols, &at(program, offset)).unwrap().iter().map(|s| s.get_name().to_string()).collect()
    }

    fn tmode_at(program: &ProgramDB, offset: i64) -> Option<i128> {
        let context = program.get_program_context_store();
        let context = context.read().unwrap();
        let tmode = context.get_register("TMode").expect("the ARM language has TMode");
        context.get_value(&tmode, &at(program, offset), false)
    }

    #[test]
    fn it_is_an_enabled_byte_analyzer_four_priorities_before_format_analysis() {
        let analyzer = ArmSymbolAnalyzer::new();
        assert_eq!(analyzer.base().get_name().to_string(), "ARM Symbol");
        assert!(analyzer.base().default_enablement());
        assert_eq!(
            analyzer.base().get_priority().priority(),
            AnalysisPriority::format_analysis().priority() - 4
        );
    }

    /// An odd `entry` label that is an external entry point in an executable block moves one byte
    /// down, taking its entry-point mark and a Thumb `TMode` with it.
    #[test]
    fn an_odd_entry_symbol_moves_down_with_its_entry_point_and_thumb_mode() {
        let Some(mut program) = arm_program("an_odd_entry_symbol_moves_down") else { return };
        label(&program, 0x1001, "entry");
        external_entry(&program, 0x1001);
        assert!(run_added(&mut ArmSymbolAnalyzer::new(), &mut program, None));

        assert_eq!(symbol_names_at(&program, 0x1000), ["entry"]);
        assert!(symbol_names_at(&program, 0x1001).is_empty());
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        assert!(SymbolTable::is_external_entry_point(&*symbols, &at(&program, 0x1000)).unwrap());
        assert!(!SymbolTable::is_external_entry_point(&*symbols, &at(&program, 0x1001)).unwrap());
        drop(symbols);
        assert_eq!(tmode_at(&program, 0x1000), Some(1));
    }

    /// A function at the odd address is replaced by a default-named one-address function at the even
    /// address; its label follows.
    #[test]
    fn a_function_at_an_odd_address_is_recreated_at_the_even_address() {
        let Some(mut program) = arm_program("a_function_at_an_odd_address") else { return };
        let body = crate::program::model::address::AddressSet::from_address(at(&program, 0x1001));
        program.create_function("tls_callback_0", &at(&program, 0x1001), &body, SourceType::Imported).unwrap();
        assert_eq!(function_entries(&program), [0x1001]);
        assert!(run_added(&mut ArmSymbolAnalyzer::new(), &mut program, None));

        assert_eq!(function_entries(&program), [0x1000]);
        assert_eq!(symbol_names_at(&program, 0x1000), ["tls_callback_0"]);
    }

    /// Even addresses, non-executable blocks and symbols outside the analyzed set stay.
    #[test]
    fn even_data_block_and_out_of_set_symbols_stay() {
        let Some(mut program) = arm_program("even_data_block_and_out_of_set") else { return };
        label(&program, 0x1002, "even");
        label(&program, 0x2001, "in_data");
        label(&program, 0x1003, "outside");
        let mut only = crate::program::model::address::AddressSet::new();
        only.add_range(&at(&program, 0x1000), &at(&program, 0x1002));
        only.add_range(&at(&program, 0x2000), &at(&program, 0x2007));
        assert!(run_added(&mut ArmSymbolAnalyzer::new(), &mut program, Some(&only)));

        assert_eq!(symbol_names_at(&program, 0x1002), ["even"]);
        assert_eq!(symbol_names_at(&program, 0x2001), ["in_data"]);
        assert_eq!(symbol_names_at(&program, 0x1003), ["outside"]);
        assert_ne!(tmode_at(&program, 0x1002), Some(1));
    }

    /// Once something is disassembled at the even address its `TMode` is left alone.
    #[test]
    fn tmode_is_not_set_over_defined_code() {
        let Some(mut program) = arm_program("tmode_is_not_set_over_defined_code") else { return };
        label(&program, 0x1001, "entry");
        crate::app::plugin::core::analysis::test_support::disassemble(&program, 0x1000);
        run_added(&mut ArmSymbolAnalyzer::new(), &mut program, None);
        assert_eq!(symbol_names_at(&program, 0x1000), ["entry"]);
    }

    #[test]
    fn it_claims_only_arm_programs() {
        let Some(program) = program_of_language("it_claims_only_arm_programs", "x86:LE:64:default", &[]) else { return };
        assert!(!Analyzer::can_analyze(&ArmSymbolAnalyzer::new(), &program));
        let Some(program) = arm_program("it_claims_only_arm_programs_arm") else { return };
        assert!(Analyzer::can_analyze(&ArmSymbolAnalyzer::new(), &program));
    }
}
