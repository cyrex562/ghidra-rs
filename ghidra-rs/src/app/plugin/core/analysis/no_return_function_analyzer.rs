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
//! # Not ported (needs the analysis driver and function creation: tasks A4 / C1)
//!
//! The `Analyzer` itself (`canAnalyze`, priority, options, the primary-symbol iterator over the
//! analyzed set), and the parts of `makeNoReturnFunction` that create things: creating a function
//! at a label with `CreateFunctionCmd`, creating the external function of an external location
//! (and following a pointer to its external symbol), the namespace checks (the function store
//! holds only global functions), and the "Non-Returning Function" analysis bookmark. The analyzer
//! wrapper calls [`NoReturnFunctionNames`] for the name test and [`mark_known_no_return_functions`]
//! as its functions come into existence.

use std::collections::HashSet;

use crate::app::plugin::core::analysis::non_returning_function_names::{
    NonReturningFunctionNames, NonReturningNamesError, ProgramFacts,
};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;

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
/// Takes the function store's write lock, then reads the symbols (the global lock order).
pub fn mark_known_no_return_functions(program: &ProgramDB, names: &NoReturnFunctionNames) -> Vec<Address> {
    let functions = program.get_function_store();
    let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
    let matching: Vec<_> = functions
        .functions()
        .filter(|f| functions.function_name(f.id(), &symbols).is_some_and(|name| names.is_no_return_name(&name)))
        .map(|f| (f.id(), f.entry().clone()))
        .collect();
    matching
        .into_iter()
        .filter_map(|(id, entry)| functions.set_no_return(id, true).then_some(entry))
        .collect()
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
