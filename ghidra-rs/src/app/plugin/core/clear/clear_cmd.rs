//! Port of `ghidra.app.plugin.core.clear.ClearCmd`: clears code units, functions, symbols,
//! bookmarks and references of an address set from a [`ProgramDB`], as selected by a
//! [`ClearOptions`].
//!
//! The command is built with the addresses to clear and the options, then applied to a program.
//! Like Java it works through the selected categories in a fixed order (code units, functions,
//! symbols, bookmarks) and finally, unless both instructions and data were cleared (which removes
//! every reference from the cleared addresses anyway), removes the references whose source type
//! is selected.
//!
//! # Not ported
//!
//! The program has no store for these categories, so the matching [`ClearType`] values
//! ([`Comments`](ClearType::Comments), [`Properties`](ClearType::Properties),
//! [`Registers`](ClearType::Registers) and [`Equates`](ClearType::Equates)) select nothing:
//! `clearComments`, `clearProperties`, `clearRegisters` and `clearEquates` have no Rust
//! counterpart. Clearing instructions never clears the base context register (the listing keeps
//! the context an instruction was decoded under with the instruction). Event suppression
//! (`setEventsEnabled`) and the Swing yield between chunks have no equivalent here.

use crate::framework::cmd::background_command::{BackgroundCommand, BackgroundCommandBase};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressRange, AddressSet, AddressSetView};
use crate::program::model::symbol::{Reference, SourceType, SymbolTable, SymbolType};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

use super::clear_options::{ClearOptions, ClearType};

/// Addresses cleared per call into the listing (Java's `AddressRangeChunker` size).
const CHUNK_SIZE: u64 = 10_000;

/// Clears the items selected by a [`ClearOptions`] from an address set. Port of `ClearCmd`; see
/// the module docs.
pub struct ClearCmd {
    base: BackgroundCommandBase,
    view: AddressSet,
    options: ClearOptions,
}

impl ClearCmd {
    /// A command clearing `options` over `view`. Port of `ClearCmd(AddressSetView,
    /// ClearOptions)`.
    pub fn new(view: AddressSet, options: ClearOptions) -> Self {
        ClearCmd { base: BackgroundCommandBase::new("Clear with Options", true, true, true), view, options }
    }

    /// A command clearing `options` over the one code unit spanning `min..=max`. Port of
    /// `ClearCmd(CodeUnit, ClearOptions)`.
    pub fn for_range(min: Address, max: Address, options: ClearOptions) -> Self {
        Self::new(AddressSet::from_start_end(min, max), options)
    }

    /// A command clearing only code (instructions and data) over `view`. Port of
    /// `ClearCmd(AddressSetView)`.
    pub fn code_only(view: AddressSet) -> Self {
        let mut options = ClearOptions::with_default_state(false);
        options.set_should_clear(ClearType::Instructions, true);
        options.set_should_clear(ClearType::Data, true);
        ClearCmd { base: BackgroundCommandBase::new("Clear code", true, true, true), view, options }
    }

    /// Port of `applyTo(Program, TaskMonitor)` for a [`ProgramDB`]: true, also when the user
    /// cancelled part way (what was cleared stays cleared).
    pub fn apply(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        match self.apply_with_cancel(program, monitor) {
            Ok(()) => monitor.set_message("Clear completed"),
            Err(_) => {}
        }
        true
    }

    /// `doApplyWithCancel`.
    fn apply_with_cancel(&self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        let options = &self.options;
        let view = &self.view;
        if options.should_clear(ClearType::Instructions) || options.should_clear(ClearType::Data) {
            self.clear_instructions_and_or_data(program, monitor)?;
        }
        if options.should_clear(ClearType::Functions) {
            clear_functions(program, view, monitor)?;
        }
        if options.should_clear(ClearType::Symbols) {
            clear_symbols(program, view, monitor)?;
        }
        if options.should_clear(ClearType::Bookmarks) {
            clear_bookmarks(program, view, monitor)?;
        }

        // if clearing instructions and data, no need to handle references separately
        if options.should_clear(ClearType::Instructions) && options.should_clear(ClearType::Data) {
            return Ok(());
        }
        let source_types = options.get_reference_source_types_to_clear();
        if !source_types.is_empty() {
            clear_references(program, view, |source| source_types.contains(&source), monitor)?;
        }
        Ok(())
    }

    /// `clearInstructionsAndOrData`.
    fn clear_instructions_and_or_data(&self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        let clear_instructions = self.options.should_clear(ClearType::Instructions);
        let clear_data = self.options.should_clear(ClearType::Data);

        monitor.initialize(self.view.num_addresses() as i64);
        monitor.set_message(match (clear_instructions, clear_data) {
            (true, false) => "Clearing Instructions...",
            (false, true) => "Clearing Data...",
            _ => "Clearing Instructions and Data...",
        });

        for range in self.view.address_ranges() {
            clear_code(program, &range, clear_instructions, clear_data, monitor)?;
        }
        Ok(())
    }
}

impl BackgroundCommand<ProgramDB> for ClearCmd {
    fn base(&self) -> &BackgroundCommandBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut BackgroundCommandBase {
        &mut self.base
    }

    fn apply_to(&mut self, obj: &mut ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        self.apply(obj, monitor)
    }
}

/// `clearCode`: clears the instructions and/or defined data starting in `range`.
fn clear_code(
    program: &ProgramDB,
    range: &AddressRange,
    clear_instructions: bool,
    clear_data: bool,
    monitor: &dyn TaskMonitor,
) -> Result<(), CancelledException> {
    if clear_data && clear_instructions {
        return clear_code_units(program, range, monitor);
    }

    let set = if clear_instructions { instruction_ranges(program, range) } else { data_ranges(program, range) };
    for r in set.address_ranges() {
        clear_code_units(program, &r, monitor)?;
    }

    // also increment monitor for skipped address
    monitor.increment_progress(range.length() as i64 - set.num_addresses() as i64);
    Ok(())
}

/// `getInstructionRanges`: the addresses of the instructions starting in `range`.
fn instruction_ranges(program: &ProgramDB, range: &AddressRange) -> AddressSet {
    let mut addresses = AddressSet::new();
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
    for id in listing.instructions_in(range.min_address(), range.max_address()) {
        let record = listing.record(id);
        addresses.add_range(record.address(), &record.address().add_wrap(i64::from(record.length()) - 1));
    }
    addresses
}

/// `getDataRanges`: the addresses of the defined data starting in `range`.
fn data_ranges(program: &ProgramDB, range: &AddressRange) -> AddressSet {
    let mut addresses = AddressSet::new();
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
    for data in listing.defined_data_in(range.min_address(), range.max_address()) {
        addresses.add_range(data.address(), &data.max_address());
    }
    addresses
}

/// `clearCodeUnits(AddressRange)`: clears the code units over `range` in chunks, checking the
/// monitor between them.
fn clear_code_units(program: &ProgramDB, range: &AddressRange, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
    let (min, max) = (range.min_address().clone(), range.max_address().clone());
    let mut chunk_start = min;
    loop {
        monitor.check_cancelled()?;
        let remaining = max.subtract(&chunk_start) as u64;
        let chunk_end = if remaining >= CHUNK_SIZE { chunk_start.add_wrap(CHUNK_SIZE as i64 - 1) } else { max.clone() };

        monitor.set_message(&format!("Clearing code at {chunk_start}"));
        program.get_listing_store().write().unwrap_or_else(|p| p.into_inner()).clear_code_units(&chunk_start, &chunk_end);
        monitor.increment_progress(chunk_end.subtract(&chunk_start) + 1);

        if chunk_end == max {
            return Ok(());
        }
        chunk_start = chunk_end.add_wrap(1);
    }
}

/// `clearFunctions`: removes the functions whose entry point is in `view`.
fn clear_functions(program: &ProgramDB, view: &AddressSet, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
    let entries: Vec<Address> = {
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        monitor.set_message("Clearing functions...");
        monitor.initialize(functions.function_count() as i64);
        functions.functions().map(|f| f.entry().clone()).filter(|entry| view.contains(entry)).collect()
    };
    for entry in entries {
        monitor.check_cancelled()?;
        monitor.increment_progress(1);
        program.remove_function(&entry);
    }
    Ok(())
}

/// `clearSymbols`: deletes the label symbols in `view` that are not pinned. Other kinds of
/// symbol (functions, namespaces) stay.
fn clear_symbols(program: &ProgramDB, view: &AddressSet, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
    let Some(first) = view.min_address() else { return Ok(()) };
    monitor.initialize(view.num_addresses() as i64);
    monitor.set_message("Clearing symbols...");

    let symbols = program.get_symbol_table();
    let mut doomed = Vec::new();
    {
        let table = symbols.read().unwrap_or_else(|p| p.into_inner());
        let mut iter = table.get_symbol_iterator_from(&first, true);
        while let Some(symbol) = iter.next_symbol() {
            monitor.check_cancelled()?;
            if !view.contains(&symbol.get_address()) {
                continue;
            }
            if symbol.get_symbol_type() != SymbolType::Label || symbol.is_pinned() {
                continue;
            }
            doomed.push(symbol);
        }
    }
    let mut table = symbols.write().unwrap_or_else(|p| p.into_inner());
    for symbol in doomed {
        monitor.check_cancelled()?;
        table.remove_symbol_special(&*symbol);
    }
    Ok(())
}

/// `clearBookmarks`: removes every bookmark at an address of `view`.
fn clear_bookmarks(program: &ProgramDB, view: &AddressSet, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
    if view.is_empty() {
        return Ok(());
    }
    monitor.initialize(view.num_addresses() as i64);
    monitor.set_message("Clearing bookmarks...");
    program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).remove_bookmarks_in_set(view, None, None, monitor)
}

/// `clearReferences` and `removeRefs`: deletes the references from addresses of `view` whose
/// source type `selected` accepts.
fn clear_references(
    program: &ProgramDB,
    view: &AddressSet,
    selected: impl Fn(SourceType) -> bool,
    monitor: &dyn TaskMonitor,
) -> Result<(), CancelledException> {
    if view.is_empty() {
        return Ok(());
    }
    monitor.initialize(view.num_addresses() as i64);
    monitor.set_message("Clearing references...");

    let references = program.get_reference_store();
    let sources: Vec<Address> = {
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        view.address_ranges()
            .flat_map(|range| references.source_addresses(range.min_address(), range.max_address()).cloned().collect::<Vec<_>>())
            .collect()
    };
    for from in sources {
        monitor.check_cancelled()?;
        let mut references = references.write().unwrap_or_else(|p| p.into_inner());
        for reference in references.references_from(&from) {
            if selected(reference.source()) {
                references.delete(reference.id());
            }
        }
        monitor.increment_progress(1);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
