//! Port of `ghidra.app.plugin.core.analysis.AbstractDemanglerAnalyzer` (Ghidra 12.2 release): the
//! base demangler analyzer. Implementations of this analyzer attempt to demangle the symbols of
//! the program being analyzed.
//!
//! Default implementations of this class exist for Microsoft and GNU; they are enabled only when
//! the program has an architecture that fits each. This analyzer calls each implementation's
//! [`do_demangle`](AbstractDemanglerAnalyzer::do_demangle) for each symbol; see the other methods
//! of the trait for the points at which behavior can be overridden.
//!
//! # Rust shape
//!
//! Java's abstract class holds the one `demangler` field and the machinery; the machinery is the
//! provided methods of [`AbstractDemanglerAnalyzer`], over the state of an
//! [`AbstractAnalyzer`] that also implements it. [`demangle_added`] is `added`.
//!
//! # Deviations
//!
//! * The release's `added` demangles the external symbols last, when its address set holds the
//!   `EXTERNAL` space. The manager of this crate never adds that space to a set, so the external
//!   locations are demangled by the first run of the analyzer, after the memory symbols
//!   ([`AbstractDemanglerAnalyzerState::externals_demangled`]).
//! * The external symbols of the program are the locations of its external store (they have no
//!   symbol in the symbol table), and the namespaces of an external location are not modeled: a
//!   demangled external takes the demangled *name* only.
//! * A [`MangledContext`] carries no program (it would be an `Arc<dyn Program>` of a program
//!   that the analysis holds mutably), so the context has none and the program is passed to
//!   [`apply`](AbstractDemanglerAnalyzer::apply) as in the release's
//!   `demangled.applyTo(program, addr, options, monitor)`, and to
//!   [`demangle`](AbstractDemanglerAnalyzer::demangle)/[`do_demangle`](AbstractDemanglerAnalyzer::do_demangle)
//!   for an implementation whose demangling reads the program (the Microsoft analyzer's C-style
//!   symbols depend on the architecture size and on a function at the address).
//! * Java catches every `Throwable` of `demangle`; a panic (a blank type name is an
//!   `IllegalArgumentException` in Java, a panic here) is caught the same way.

use std::panic::AssertUnwindSafe;

use crate::app::services::abstract_analyzer::AbstractAnalyzer;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::cmd::label::demangler_cmd::panic_message;
use crate::demangler::demangle_exception::DemangledException;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::demangler::mangled_context::MangledContext;
use crate::program::database::program_db::ProgramDB;
use crate::program::database::symbol::symbol_manager::SymbolManagerDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::listing::Program;
use crate::program::model::symbol::{
    DefaultSymbolUtilities, SourceType, Symbol, SymbolTable, SymbolType, SymbolUtilities, GLOBAL_NAMESPACE_ID,
};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// What an implementation of the analyzer keeps besides its [`AbstractAnalyzer`] state.
#[derive(Debug, Default)]
pub struct AbstractDemanglerAnalyzerState {
    /// Whether the external symbols were demangled (see the module docs).
    pub externals_demangled: bool,
}

/// The base demangler analyzer. See the module docs.
pub trait AbstractDemanglerAnalyzer: AbstractAnalyzer {
    /// The analyzer's demangler state.
    fn demangler_state(&mut self) -> &mut AbstractDemanglerAnalyzerState;

    /// The implementation-specific demangling callback: the demangled object, `None` if
    /// demangling was unsuccessful.
    ///
    /// Mirrors `doDemangle(MangledContext, MessageLog)`; `program` is the program the context
    /// would carry (see the module docs), for an implementation whose demangling reads it.
    ///
    /// # Errors
    /// A problem demangling or building the result.
    fn do_demangle(
        &self,
        program: &dyn Program,
        mangled_context: &MangledContext,
        log: &mut MessageLog,
    ) -> Result<Option<Box<dyn DemangledObject>>, DemangledException>;

    /// Called before each analysis request to ensure that the current options (which may have
    /// user-defined input) will work with the current demangler.
    ///
    /// Mirrors `validateOptions(DemanglerOptions, MessageLog)`.
    fn validate_options(&self, _options: &DemanglerOptions, _log: &mut MessageLog) -> bool {
        // override to validate custom options for a particular demangler
        true
    }

    /// Creates the options for the demangler used by implementations of this analyzer. This is
    /// called before each [`added`](AbstractAnalyzer::added) call processes symbols.
    ///
    /// Mirrors `getOptions()`.
    fn get_options(&self) -> DemanglerOptions {
        // note: these can be stored in the analyzer subclass and updated when the analysis
        //       options change
        let mut options = DemanglerOptions::new();
        options.set_apply_signature(true);
        options.set_apply_calling_convention(true);
        options.set_do_disassembly(true);
        options.set_demangle_only_known_patterns(false);
        options
    }

    /// Cleans the name of a symbol (`SymbolUtilities.getCleanSymbolName`). Mirrors
    /// `cleanSymbol(Address, String)`.
    fn clean_symbol(&self, address: &Address, name: &str) -> String {
        DefaultSymbolUtilities.get_clean_symbol_name(name, address)
    }

    /// True if this analyzer should *not* attempt to demangle the given symbol.
    ///
    /// Mirrors `skipSymbol(Symbol)`; `db` and `function_signature_source` supply what the release
    /// reads from `symbol.getObject()`: the function of a function symbol, its thunk state and
    /// signature source.
    fn skip_symbol(&self, db: &ProgramDB, symbol: &dyn Symbol) -> bool {
        if symbol.get_source() == SourceType::Default {
            return true;
        }

        // Only demangle global or external symbols when directly parented to a Library namespace
        if symbol.is_external() {
            // the external locations are filtered where they are listed
        } else if symbol.get_parent_id() != GLOBAL_NAMESPACE_ID {
            return true;
        }

        // Someone has already added arguments or return to the function signature. Treatment of
        // thunks must be handled later since thunk relationship may need to be broken
        if symbol.get_symbol_type() == SymbolType::Function {
            let function = crate::app::cmd::function::create_function_cmd::function_at(db, &symbol.get_address());
            if let Some(function) = function {
                let signature_source =
                    db.get_function_store().read().unwrap_or_else(|p| p.into_inner()).signature_source(function.id());
                if !function.is_thunk() && signature_source.is_higher_or_equal_priority_than(&SourceType::Imported) {
                    return true;
                }
            }
        }

        false
    }

    /// This class's default demangle method. This may be overridden to change how errors are
    /// handled: the demangled object, `None` if unsuccessful.
    ///
    /// Mirrors `demangle(MangledContext, MessageLog)`.
    fn demangle(
        &self,
        program: &dyn Program,
        mangled_context: &MangledContext,
        log: &mut MessageLog,
    ) -> Option<Box<dyn DemangledObject>> {
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| self.do_demangle(program, mangled_context, log)));
        let error = match result {
            Ok(Ok(demangled)) => return demangled,
            Ok(Err(e)) => {
                if e.is_invalid_mangled_name() {
                    return None; // ignore invalid names, consider as not an error
                }
                e.to_string()
            }
            Err(panic) => panic_message(&panic),
        };

        let mangled = mangled_context.mangled();
        let addr = mangled_context.address().map(|a| a.to_string()).unwrap_or_else(|| "null".to_string());
        log.append_msg(format!("Unable to demangle symbol: {mangled} at {addr}.  Message: {error}"));
        None
    }

    /// Applies the given demangled object to the program.
    ///
    /// Mirrors `apply(MangledContext, DemangledObject, boolean, MessageLog, TaskMonitor)`.
    fn apply(
        &self,
        program: &mut dyn Program,
        mangled_context: &MangledContext,
        demangled: &mut dyn DemangledObject,
        is_primary: bool,
        log: &mut MessageLog,
        monitor: &dyn TaskMonitor,
    ) {
        demangled.base_mut().is_primary = is_primary;

        let Some(addr) = mangled_context.address() else { return };
        let options = mangled_context.options();
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| demangled.apply_to(program, &addr, options, monitor)));
        match outcome {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => {
                let error_string = demangled.base().error_message.clone();
                self.log_apply_error_message(log, demangled, &addr, None, error_string.as_deref());
            }
            Ok(Err(e)) => self.log_apply_error_message(log, demangled, &addr, Some(e.to_string()), None),
            Err(panic) => self.log_apply_error_message(log, demangled, &addr, Some(panic_message(&panic)), None),
        }
    }

    /// Mirrors `logApplyErrorMessage`.
    fn log_apply_error_message(
        &self,
        log: &mut MessageLog,
        demangled: &dyn DemangledObject,
        address: &Address,
        exception: Option<String>,
        error_string: Option<&str>,
    ) {
        let (message, name) = if let Some(exception) = exception {
            (exception, String::new())
        } else if let Some(error_string) = error_string {
            (error_string.to_string(), String::new())
        } else {
            // Eventually, if we switch all errors over to being passed by an exception, then we
            // can eliminate this block of code (and not pass null into this method).
            (format!("Unknown error at address {address}"), format!("\n\t{}", demangled.get_name()))
        };

        let class_name = std::any::type_name_of_val(demangled).rsplit("::").next().unwrap_or("DemangledObject");
        log.append_msg_from(
            Some(&AbstractAnalyzer::base(self).get_name().to_string()),
            &format!("Apply failure ({class_name}: {message})\n\t{}{name}", demangled.get_mangled_string()),
        );
    }
}

/// The context of one symbol: its cleaned name at its address (`createMangledContext`).
fn create_mangled_context<A: AbstractDemanglerAnalyzer + ?Sized>(
    analyzer: &A,
    options: &DemanglerOptions,
    address: &Address,
    name: &str,
) -> MangledContext {
    let mangled = analyzer.clean_symbol(address, name);
    MangledContext::new(None, options.clone(), mangled, Some(address.clone()))
}

/// `added`: demangles the symbols of `set` and applies the results.
///
/// # Errors
/// [`CancelledException`] when the monitor is cancelled.
pub fn demangle_added<A: AbstractDemanglerAnalyzer + ?Sized>(
    analyzer: &mut A,
    program: &mut dyn Program,
    set: &dyn AddressSetView,
    monitor: &dyn TaskMonitor,
    log: &mut MessageLog,
) -> Result<bool, CancelledException> {
    monitor.set_indeterminate(true);
    // NOTE: demangling of Externals may lose mangled name if original imported name has already
    // been assigned to the External symbol (e.g., ordinal based name)
    let result = do_added(analyzer, program, set, monitor, log);
    monitor.set_indeterminate(false);
    result
}

fn do_added<A: AbstractDemanglerAnalyzer + ?Sized>(
    analyzer: &mut A,
    program: &mut dyn Program,
    set: &dyn AddressSetView,
    monitor: &dyn TaskMonitor,
    log: &mut MessageLog,
) -> Result<bool, CancelledException> {
    let options = analyzer.get_options();
    if !analyzer.validate_options(&options, log) {
        log.append_msg_from(
            Some(&AbstractAnalyzer::base(analyzer).get_name().to_string()),
            "Invalid demangler options--cannot demangle",
        );
        return Ok(false);
    }

    // Demangle external symbols after memory symbols. This is done to compensate for cases where
    // the mangled name on externals may be lost after demangling when an alternate Ordinal symbol
    // exists. The external mangled name is helpful in preserving thunk relationships when mangled
    // symbols have been placed on a thunk.
    let demangle_externals = !analyzer.demangler_state().externals_demangled && !set.is_empty();

    let memory_symbol_count = demangle_symbols(analyzer, program, Some(set), 0, &options, log, monitor)?;
    if demangle_externals {
        analyzer.demangler_state().externals_demangled = true;
        // process external symbols last
        demangle_symbols(analyzer, program, None, memory_symbol_count, &options, log, monitor)?;
    }

    Ok(true)
}

/// A symbol to demangle, as read when the pass starts.
struct Candidate {
    address: Address,
    name: String,
}

/// Demangles and applies the program's symbols: the primary symbols of `set` (`None`: the
/// external locations) and, after each, the other symbols at its address.
fn demangle_symbols<A: AbstractDemanglerAnalyzer + ?Sized>(
    analyzer: &mut A,
    program: &mut dyn Program,
    set: Option<&dyn AddressSetView>,
    initial_count: usize,
    options: &DemanglerOptions,
    log: &mut MessageLog,
    monitor: &dyn TaskMonitor,
) -> Result<usize, CancelledException> {
    let mut count = initial_count;
    let name = AbstractAnalyzer::base(analyzer).get_name().to_string();

    let Some(set) = set else {
        // the external symbols
        for candidate in external_candidates(analyzer, program) {
            monitor.check_cancelled()?;
            count += 1;
            if count % 100 == 0 {
                monitor.set_message(&format!("{name} - {count} symbols"));
            }
            demangle_one(analyzer, program, options, &candidate, true, log, monitor);
        }
        return Ok(count);
    };

    // Note: the iterator of the release continually needs to reinitialize due to symbol changes;
    //       the addresses of the primary symbols are read first, and each symbol is read again
    //       when its turn comes
    for address in primary_symbol_addresses(program, set) {
        monitor.check_cancelled()?;

        count += 1;
        if count % 100 == 0 {
            monitor.set_message(&format!("{name} - {count} symbols"));
        }

        let primary = {
            let Some(db) = program.as_program_db() else { return Ok(count) };
            let symbols = db.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            symbols.get_primary_symbol(&address).ok().flatten().filter(|symbol| {
                !analyzer.skip_symbol(db, symbol.as_ref())
            })
        };
        if let Some(primary) = primary {
            let candidate = Candidate { address: address.clone(), name: primary.get_name().to_string() };
            demangle_one(analyzer, program, options, &candidate, true, log, monitor);
        }

        demangle_non_primary_symbols(analyzer, program, &address, options, log, monitor)?;
    }

    Ok(count)
}

fn demangle_non_primary_symbols<A: AbstractDemanglerAnalyzer + ?Sized>(
    analyzer: &mut A,
    program: &mut dyn Program,
    address: &Address,
    options: &DemanglerOptions,
    log: &mut MessageLog,
    monitor: &dyn TaskMonitor,
) -> Result<(), CancelledException> {
    let candidates: Vec<Candidate> = {
        let Some(db) = program.as_program_db() else { return Ok(()) };
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        symbols
            .get_symbols(address)
            .unwrap_or_default()
            .into_iter()
            .filter(|symbol| !(symbol.is_primary() || analyzer.skip_symbol(db, symbol.as_ref())))
            .map(|symbol| Candidate { address: symbol.get_address(), name: symbol.get_name().to_string() })
            .collect()
    };
    for candidate in candidates {
        monitor.check_cancelled()?;
        demangle_one(analyzer, program, options, &candidate, false, log, monitor);
    }
    Ok(())
}

fn demangle_one<A: AbstractDemanglerAnalyzer + ?Sized>(
    analyzer: &mut A,
    program: &mut dyn Program,
    options: &DemanglerOptions,
    candidate: &Candidate,
    is_primary: bool,
    log: &mut MessageLog,
    monitor: &dyn TaskMonitor,
) {
    let mangled_context = create_mangled_context(analyzer, options, &candidate.address, &candidate.name);
    if let Some(mut demangled) = analyzer.demangle(&*program, &mangled_context, log) {
        analyzer.apply(program, &mangled_context, demangled.as_mut(), is_primary, log, monitor);
    }
}

/// The addresses of the primary symbols of memory in `set`, in address order.
fn primary_symbol_addresses(program: &dyn Program, set: &dyn AddressSetView) -> Vec<Address> {
    let Some(db) = program.as_program_db() else { return Vec::new() };
    let symbols = db.get_symbol_table();
    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
    primary_addresses_of(&symbols, set)
}

fn primary_addresses_of(symbols: &SymbolManagerDB, set: &dyn AddressSetView) -> Vec<Address> {
    let mut addresses = Vec::new();
    let mut iterator = symbols.get_all_symbols(false);
    while let Some(symbol) = iterator.next_symbol() {
        let address = symbol.get_address();
        if symbol.is_primary() && address.is_memory_address() && set.contains(&address) {
            addresses.push(address);
        }
    }
    addresses
}

/// The external locations a pass over the external symbols demangles: the locations with a name
/// of their own (`skipSymbol`: not a DEFAULT source), skipping those with a signature of at
/// least IMPORTED priority.
fn external_candidates<A: AbstractDemanglerAnalyzer + ?Sized>(analyzer: &A, program: &dyn Program) -> Vec<Candidate> {
    let _ = analyzer;
    let Some(db) = program.as_program_db() else { return Vec::new() };
    let externals = db.get_external_store();
    let externals = externals.read().unwrap_or_else(|p| p.into_inner());
    let mut candidates = Vec::new();
    for location in externals.locations() {
        if location.source() == SourceType::Default {
            continue;
        }
        let Some(label) = location.label() else { continue };
        let address = crate::program::database::external::external_store::ExternalStore::external_address(location.ext_addr());
        // Someone has already added arguments or return to the function signature
        if let Some(function) = crate::app::cmd::function::create_function_cmd::function_at(db, &address) {
            let signature_source =
                db.get_function_store().read().unwrap_or_else(|p| p.into_inner()).signature_source(function.id());
            if !function.is_thunk() && signature_source.is_higher_or_equal_priority_than(&SourceType::Imported) {
                continue;
            }
        }
        candidates.push(Candidate { address, name: label.to_string() });
    }
    candidates
}
