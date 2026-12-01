//! The data-driven part of `ghidra.app.plugin.core.analysis.NoReturnFunctionAnalyzer` ("Non-Returning
//! Functions - Known"): which function names are known not to return, and marking the program's
//! functions with those names no-return, so the disassembler stops after calls to them.
//!
//! # Ported
//!
//! * `loadFunctionNamesIfNeeded`: the name lists the program's constraints select
//!   ([`NonReturningFunctionNames`]) read into an exact-name set and a wildcard-prefix set, with
//!   `#` comments, blank lines and trailing `*` wildcards, and the leading `_` of an entry
//!   dropped (Java warns about it; a name that is only underscores is ignored here, where Java's
//!   loop would run off the line).
//! * the name test of `added`: a symbol's leading `_` characters are stripped, then it matches an
//!   exact name, or starts with a wildcard prefix ([`NoReturnFunctionNames::is_no_return_name`]).
//! * `makeNoReturnFunction` for a function that already exists ([`mark_known_no_return_functions`]):
//!   `Function.setNoReturn(true)` (on a thunk, on the function it thunks).
//!
//! # Not ported
//!
//! * `makeNoReturnFunction`'s external locations are handled ([`NoReturnFunctionAnalyzer`] marks
//!   the function of each external location with a known name, creating it if needed); not ported
//!   is the pointer-to-external association check, the namespace checks beyond "global" (the
//!   function store holds only global functions), `SymbolType.FUNCTION.isValidParent`, and the
//!   "Non-Returning Function" analysis bookmark (`Create Analysis Bookmarks` is registered and read
//!   but the program has no bookmark manager).
//!
//! # The analyzer
//!
//! [`NoReturnFunctionAnalyzer`] wraps the name test ([`NoReturnFunctionNames`]) and the marking
//! of functions. A program with imports keeps a function per import at the address the loader gave
//! it (in the linkage block); calls reach it through a thunk, and a thunk follows its target's
//! no-return flag.

use std::collections::HashSet;

use crate::app::plugin::core::analysis::non_returning_function_names::{
    NonReturningFunctionNames, NonReturningNamesError, ProgramFacts,
};
use crate::app::cmd::function::create_function_cmd::{function_at, CreateFunctionCmd};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::listing::Program;
use crate::program::model::symbol::{SymbolTable, SymbolType, GLOBAL_NAMESPACE_ID};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The no-return names that apply to a program: exact names and `prefix*` wildcards, with leading
/// underscores removed from both.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NoReturnFunctionNames {
    names: HashSet<String>,
    wildcard_prefixes: Vec<String>,
}

impl NoReturnFunctionNames {
    /// The names of the lists that apply to `facts` (Java's `loadFunctionNamesIfNeeded` over
    /// `NonReturningFunctionNames.findDataFiles`); empty when none applies.
    ///
    /// # Errors
    /// [`NonReturningNamesError`] when a constraint names a list that is not vendored.
    pub fn for_program(facts: &ProgramFacts) -> Result<NoReturnFunctionNames, NonReturningNamesError> {
        let files = NonReturningFunctionNames::shared().data_files(facts)?;
        Ok(Self::from_lists(files))
    }

    /// The names in the given list files' text. A line is a name, a `prefix*` wildcard, a `#`
    /// comment or blank.
    pub fn from_lists<'a>(lists: impl IntoIterator<Item = &'a str>) -> NoReturnFunctionNames {
        let mut loaded = NoReturnFunctionNames::default();
        for list in lists {
            for line in list.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let name = line.trim_start_matches('_');
                if let Some(prefix) = name.strip_suffix('*') {
                    if !loaded.wildcard_prefixes.iter().any(|p| p == prefix) {
                        loaded.wildcard_prefixes.push(prefix.to_string());
                    }
                } else if !name.is_empty() {
                    loaded.names.insert(name.to_string());
                }
            }
        }
        loaded
    }

    /// Whether a symbol named `symbol_name` is a known function that does not return: its leading
    /// `_` characters are ignored, and the rest is an exact name or begins with a wildcard prefix.
    pub fn is_no_return_name(&self, symbol_name: &str) -> bool {
        let name = symbol_name.trim_start_matches('_');
        self.names.contains(name) || self.wildcard_prefixes.iter().any(|prefix| name.starts_with(prefix.as_str()))
    }

    /// Whether there are no names (no list applies to the program).
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.wildcard_prefixes.is_empty()
    }
}

/// Marks every function of `program` whose name is in `names` no-return, returning their entry
/// points in address order. Functions already marked are returned too, as Java's
/// `functionAt.setNoReturn(true)` is applied to each match.
///
/// Takes the function store's write lock, then reads the externals and the symbols (the global
/// lock order).
pub fn mark_known_no_return_functions(program: &ProgramDB, names: &NoReturnFunctionNames) -> Vec<Address> {
    let functions = program.get_function_store();
    let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
    let externals = program.get_external_store();
    let externals = externals.read().unwrap_or_else(|p| p.into_inner());
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
    let matching: Vec<_> = functions
        .functions()
        .filter(|f| functions.function_name(f.id(), &symbols, &externals).is_some_and(|name| names.is_no_return_name(&name)))
        .map(|f| (f.id(), f.entry().clone()))
        .collect();
    matching
        .into_iter()
        .filter_map(|(id, entry)| functions.set_no_return(id, true).then_some(entry))
        .collect()
}

/// The analyzer. Port of `NoReturnFunctionAnalyzer`.
pub struct NoReturnFunctionAnalyzer {
    base: AbstractAnalyzerBase,
    create_bookmarks_enabled: bool,
    function_names: Option<NoReturnFunctionNames>,
}

impl NoReturnFunctionAnalyzer {
    /// `NoReturnFunctionAnalyzer.NAME`.
    pub const NAME: &'static str = "Non-Returning Functions - Known";
    /// `NoReturnFunctionAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Locates known functions by name, that generally do not return (exit, abort, etc) and sets the \"No Return\" flag.";
    /// `NoReturnFunctionAnalyzer.OPTION_NAME_CREATE_BOOKMARKS`.
    pub const OPTION_NAME_CREATE_BOOKMARKS: &'static str = "Create Analysis Bookmarks";
    const OPTION_DESCRIPTION_CREATE_BOOKMARKS: &'static str =
        "If checked, an analysis bookmark will created on each function marked as non-returning.";
    const OPTION_DEFAULT_CREATE_BOOKMARKS_ENABLED: bool = true;

    /// `NoReturnFunctionAnalyzer()`: a byte analyzer, enabled by default, that runs before almost
    /// all others (`FORMAT_ANALYSIS.before().before().before()`), since non-returning functions
    /// cause many issues that are slow to fix later.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_default_enablement(true);
        base.set_priority(AnalysisPriority::format_analysis().before().before().before());
        NoReturnFunctionAnalyzer {
            base,
            create_bookmarks_enabled: Self::OPTION_DEFAULT_CREATE_BOOKMARKS_ENABLED,
            function_names: None,
        }
    }

    /// `makeNoReturnFunction` for external symbols: an external location whose label is a known
    /// no-return name gets its function (`ExternalLocation.createFunction`) marked no-return, so
    /// the thunks that reach it (an import's linkage-block pointer and PLT stub) are no-return
    /// too.
    fn mark_external_functions(
        program: &ProgramDB,
        names: &NoReturnFunctionNames,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let matching: Vec<_> = {
            let externals = program.get_external_store();
            let externals = externals.read().unwrap_or_else(|p| p.into_inner());
            let found = externals
                .locations()
                .filter(|l| l.label().is_some_and(|label| names.is_no_return_name(label)))
                .map(|l| l.id())
                .collect();
            found
        };
        for location in matching {
            monitor.check_cancelled()?;
            if let Ok(function) = program.create_ext_location_function(location) {
                program
                    .get_function_store()
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .set_no_return(function, true);
            }
        }
        Ok(())
    }

    /// `makeNoReturnFunction`: marks the function at `address` no-return, creating it first when
    /// the symbol is a label.
    fn make_no_return_function(
        program: &ProgramDB,
        address: &Address,
        symbol_name: &str,
        is_label: bool,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) {
        if is_label {
            CreateFunctionCmd::for_entry(address.clone()).apply(program, monitor);
        }
        let Some(function) = function_at(program, address) else {
            log.append_msg(format!("Failed to create \"no return\" function {symbol_name} at {address}"));
            return;
        };
        program.get_function_store().write().unwrap_or_else(|p| p.into_inner()).set_no_return(function.id(), true);
        // disassembled later after all bad functions have been marked
    }
}

impl Default for NoReturnFunctionAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for NoReturnFunctionAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// `canAnalyze`: a no-return name list applies to the program.
    fn can_analyze(&self, program: &dyn Program) -> bool {
        NonReturningFunctionNames::shared().has_data_files(&ProgramFacts::of_program(program))
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_CREATE_BOOKMARKS,
            Box::new(self.create_bookmarks_enabled),
            None,
            Self::OPTION_DESCRIPTION_CREATE_BOOKMARKS,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.create_bookmarks_enabled =
            options.get_boolean(Self::OPTION_NAME_CREATE_BOOKMARKS, self.create_bookmarks_enabled);
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        // `loadFunctionNamesIfNeeded`
        if self.function_names.is_none() {
            match NoReturnFunctionNames::for_program(&ProgramFacts::of_program(program)) {
                Ok(names) => self.function_names = Some(names),
                Err(e) => {
                    log.append_msg(format!("Failed to load non-returning function name list: {e}"));
                    return Ok(true);
                }
            }
        }
        let Some(names) = &self.function_names else { return Ok(true) };
        let Some(program) = program.as_program_db() else { return Ok(false) };

        // the primary symbols in the set, in address order
        let candidates: Vec<_> = {
            let symbols = program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            let mut found = Vec::new();
            let mut iter = symbols.get_all_symbols(false);
            while let Some(symbol) = iter.next_symbol() {
                monitor.check_cancelled()?;
                // skip noreturn marking if its namespace is not global: it prevents class methods
                // (`Menu::_exit()`) from being marked incorrectly
                if !symbol.is_primary()
                    || !matches!(symbol.get_symbol_type(), SymbolType::Label | SymbolType::Function)
                    || symbol.get_parent_id() != GLOBAL_NAMESPACE_ID
                    || !set.contains(&symbol.get_address())
                {
                    continue;
                }
                found.push(symbol);
            }
            found
        };
        // the name a symbol reads as: a DEFAULT thunk is named after the function it thunks
        // (resolved with the symbol lock released)
        let matching: Vec<(Address, String, bool)> = candidates
            .iter()
            .map(|symbol| (symbol, program.symbol_display_name(symbol.as_ref())))
            .filter(|(_, name)| names.is_no_return_name(name))
            .map(|(symbol, name)| (symbol.get_address(), name, symbol.get_symbol_type() == SymbolType::Label))
            .collect();
        for (address, name, is_label) in matching {
            monitor.check_cancelled()?;
            Self::make_no_return_function(program, &address, &name, is_label, monitor, log);
        }
        Self::mark_external_functions(program, names, monitor)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_exactly_or_by_wildcard_prefix_ignoring_leading_underscores() {
        let names = NoReturnFunctionNames::from_lists(["# comment\r\n\r\nexit\r\n  abort  \r\n__longjmp\r\ncxa_*\r\n"]);
        for hit in ["exit", "_exit", "__exit", "abort", "longjmp", "_longjmp", "__cxa_throw", "cxa_", "__cxa_bad_cast"] {
            assert!(names.is_no_return_name(hit), "{hit}");
        }
        for miss in ["exitx", "xexit", "main", "", "___", "ex", "my_cxa_throw", "abort2"] {
            assert!(!names.is_no_return_name(miss), "{miss}");
        }
    }

    #[test]
    fn an_underscore_only_entry_is_ignored() {
        let names = NoReturnFunctionNames::from_lists(["___\nexit\n_*\n"]);
        // `_*` is a wildcard with an empty prefix: everything matches, as in Java after stripping
        assert!(names.is_no_return_name("anything"));
        let names = NoReturnFunctionNames::from_lists(["___\nexit\n"]);
        assert!(!names.is_no_return_name("___"));
        assert!(names.is_no_return_name("exit"));
    }

    #[test]
    fn the_elf_list_names_the_libc_functions_that_do_not_return() {
        let facts = ProgramFacts {
            executable_format: "Executable and Linking Format (ELF)".into(),
            compiler_spec_id: "gcc".into(),
            compiler: "unknown".into(),
        };
        let names = NoReturnFunctionNames::for_program(&facts).unwrap();
        for hit in ["exit", "_exit", "abort", "__stack_chk_fail", "__cxa_throw", "pthread_exit", "__assert_fail"] {
            assert!(names.is_no_return_name(hit), "{hit}");
        }
        for miss in ["puts", "printf", "main", "fact"] {
            assert!(!names.is_no_return_name(miss), "{miss}");
        }
    }

    #[test]
    fn a_program_no_list_applies_to_has_no_names() {
        let facts = ProgramFacts { executable_format: String::new(), compiler_spec_id: "default".into(), compiler: "unknown".into() };
        assert!(NoReturnFunctionNames::for_program(&facts).unwrap().is_empty());
    }
}

#[cfg(test)]
mod analyzer_tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{
        at, disassemble, function, function_entries, instruction_offsets, label, run_added, x86_program, Block,
    };
    use crate::app::services::analyzer::Analyzer;
    use crate::app::services::analyzer_type::AnalyzerType;
    use crate::app::util::opinion::elf_loader::ELF_NAME;
    use crate::program::model::address::AddressSet;
    use crate::program::model::symbol::SourceType;

    /// ```text
    /// 0x1000: call 0x1100 (exit); nop; ret       0x1100: ret       0x1200: ret
    /// ```
    fn program(test: &str, format: &str) -> Option<ProgramDB> {
        let mut code = vec![0xccu8; 0x300];
        code[0..5].copy_from_slice(&[0xe8, 0xfb, 0x00, 0x00, 0x00]);
        code[5] = 0x90;
        code[6] = 0xc3;
        code[0x100] = 0xc3;
        code[0x200] = 0xc3;
        let program = x86_program(test, &[Block { name: "text", start: 0x1000, bytes: &code, execute: true }])?;
        program.set_executable_format(format);
        Some(program)
    }

    #[test]
    fn it_is_the_known_non_returning_functions_byte_analyzer() {
        let analyzer = NoReturnFunctionAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "Non-Returning Functions - Known");
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::ByteAnalyzer);
        // FORMAT_ANALYSIS.before().before().before()
        assert_eq!(analyzer.get_priority().priority(), 97);
        assert!(analyzer.get_description().contains("\"No Return\" flag"));
    }

    #[test]
    fn it_can_analyze_programs_a_name_list_applies_to() {
        let Some(elf) = program("it_can_analyze_programs_a_name_list_applies_to", ELF_NAME) else { return };
        let analyzer = NoReturnFunctionAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert!(analyzer.can_analyze(&elf));
        elf.set_executable_format("Raw Binary");
        assert!(!analyzer.can_analyze(&elf));
    }

    #[test]
    fn labels_with_known_names_become_no_return_functions() {
        let Some(mut program) = program("labels_with_known_names_become_no_return_functions", ELF_NAME) else { return };
        label(&program, 0x1100, "_exit");
        label(&program, 0x1200, "puts");
        let mut analyzer = NoReturnFunctionAnalyzer::new();
        assert!(run_added(&mut analyzer, &mut program, None));

        // the label at a known name gets a function, marked; the other is not touched
        assert_eq!(function_entries(&program), vec![0x1100]);
        let functions = program.get_function_store();
        let functions = functions.read().unwrap();
        assert!(functions.has_no_return(function(&program, 0x1100).unwrap().id()));
    }

    #[test]
    fn an_external_location_with_a_known_name_gets_a_no_return_function() {
        let Some(mut program) = program("an_external_location_with_a_known_name_gets_a_no_return_function", ELF_NAME)
        else {
            return;
        };
        let (location, function) = program.add_ext_function(None, "exit", SourceType::Imported).unwrap();
        let (_, other) = program.add_ext_function(None, "puts", SourceType::Imported).unwrap();
        let mut analyzer = NoReturnFunctionAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        let functions = program.get_function_store();
        let functions = functions.read().unwrap();
        assert!(functions.has_no_return(function), "external exit ({location:?}) does not return");
        assert!(!functions.has_no_return(other));
    }

    #[test]
    fn an_existing_function_with_a_known_name_is_marked() {
        let Some(mut program) = program("an_existing_function_with_a_known_name_is_marked", ELF_NAME) else { return };
        let entry = at(&program, 0x1100);
        let body = AddressSet::from_address(entry.clone());
        program.create_function("abort", &entry, &body, SourceType::Imported).unwrap();
        let other = at(&program, 0x1200);
        program.create_function("work", &other, &AddressSet::from_address(other.clone()), SourceType::Imported).unwrap();
        let mut analyzer = NoReturnFunctionAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        assert!(function(&program, 0x1100).unwrap().is_no_return());
        assert!(!function(&program, 0x1200).unwrap().is_no_return());
    }

    #[test]
    fn only_symbols_in_the_added_set_are_considered() {
        let Some(mut program) = program("only_symbols_in_the_added_set_are_considered", ELF_NAME) else { return };
        label(&program, 0x1100, "exit");
        label(&program, 0x1200, "abort");
        let mut later = AddressSet::new();
        later.add_range(&at(&program, 0x1180), &at(&program, 0x12ff));
        let mut analyzer = NoReturnFunctionAnalyzer::new();
        run_added(&mut analyzer, &mut program, Some(&later));
        assert_eq!(function_entries(&program), vec![0x1200]);
    }

    #[test]
    fn disassembly_stops_after_a_call_to_a_function_the_analyzer_marked() {
        let Some(mut program) = program("disassembly_stops_after_a_call_to_a_function_the_analyzer_marked", ELF_NAME)
        else {
            return;
        };
        label(&program, 0x1100, "__stack_chk_fail");
        let mut analyzer = NoReturnFunctionAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        disassemble(&program, 0x1000);
        // not the nop after the call, nor the destination
        assert_eq!(instruction_offsets(&program), vec![0x1000]);
    }
}
