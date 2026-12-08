//! Port of `ghidra.feature.fid.cmd.ApplyFidEntriesCommand`: applies what the Function ID
//! databases know of a program's functions to it.
//!
//! For each function with matches it decides on a name (or names), then renames the function
//! (symbol source ANALYSIS), writes a plate comment, and sets an analysis bookmark; where
//! several names are equally likely it labels the function with all of them, marks it with a
//! "Function ID Conflict" bookmark, and gives the primary symbol a `FID_conflict:` prefix.
//!
//! # Differences from Java
//!
//! * Java's `getFIDLocations` is an `AddressSetViewAdapter` of the addresses given names;
//!   [`ApplyFidEntriesCommand::get_fid_locations`] is that [`AddressSet`].
//! * `Function.setComment` is the plate comment at the entry point, and `Symbol.delete()` of a
//!   function symbol removes the function (leaving its name as a label), as in Java.
//! * Where Java iterates a `HashSet<String>` of names, the names are visited in the order Java's
//!   `HashSet` yields them (see [`java_hash_set_order`]): the first name labeled is the one a
//!   still-default function takes as its own.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::app::cmd::label::set_label_primary_cmd::SetLabelPrimaryCmd;
use crate::feature::fid::db::fid_program_id::FidProgramID;
use crate::feature::fid::service::fid_search_result::FidSearchResult;
use crate::feature::fid::service::fid_service::{FidService, ProcessProgramError};
use crate::feature::fid::service::match_name_analysis::MatchNameAnalysis;
use crate::feature::fid::service::name_versions::NameVersions;
use crate::program::database::function::function_store::FunctionId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet};
use crate::program::model::listing::{bookmark_type, CommentType};
use crate::program::model::symbol::{SourceType, Symbol, SymbolTable, SymbolType, GLOBAL_NAMESPACE_ID};
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// `FID_CONFLICT`: the prefix of the name of a function labeled with several names.
pub const FID_CONFLICT: &str = "FID_conflict:";
/// `FID_BOOKMARK_CATEGORY`.
pub const FID_BOOKMARK_CATEGORY: &str = "Function ID Analyzer";
/// `FIDCONFLICT_BOOKMARK_CATEGORY`.
pub const FIDCONFLICT_BOOKMARK_CATEGORY: &str = "Function ID Conflict";
/// `MAGIC_MULTIPLE_MATCH_LIMIT`: the most names a function is given at once, plus one.
pub const MAGIC_MULTIPLE_MATCH_LIMIT: usize = 10;
/// `MAGIC_MULTIPLE_LIBRARY_LIMIT`.
pub const MAGIC_MULTIPLE_LIBRARY_LIMIT: usize = 5;
/// `MAX_PLATE_COMMENT_LINE_LENGTH`.
pub const MAX_PLATE_COMMENT_LINE_LENGTH: usize = 58;

/// `String.hashCode()`: over the UTF-16 code units.
fn java_string_hash(s: &str) -> i32 {
    s.encode_utf16().fold(0i32, |h, unit| h.wrapping_mul(31).wrapping_add(i32::from(unit)))
}

/// The order Java's `HashSet<String>` yields `names`, added in the order given. The set has the
/// default 16 buckets (it never holds the 13 members that make it grow, here): by bucket, which
/// is the spread hash masked, and within a bucket in the order added.
pub fn java_hash_set_order(names: Vec<String>) -> Vec<String> {
    let mut keyed: Vec<(i32, usize, String)> = names
        .into_iter()
        .enumerate()
        .map(|(index, name)| {
            let hash = java_string_hash(&name);
            let spread = hash ^ ((hash as u32) >> 16) as i32;
            (spread & 15, index, name)
        })
        .collect();
    keyed.sort_by_key(|(bucket, index, _)| (*bucket, *index));
    keyed.into_iter().map(|(_, _, name)| name).collect()
}

/// The command. Port of `ApplyFidEntriesCommand`.
pub struct ApplyFidEntriesCommand {
    name_analysis: MatchNameAnalysis,
    affected_locations: AddressSet,
    multi_match_names: BTreeMap<String, Vec<Address>>,
    conflict_functions: Vec<Address>,
    always_apply_fid_labels: bool,
    score_threshold: f32,
    multi_name_score_threshold: f32,
    create_bookmarks_enabled: bool,
    ignore_compiler_spec: bool,
    status_msg: Option<String>,
}

impl ApplyFidEntriesCommand {
    /// `ApplyFidEntriesCommand(AddressSetView, float, float, boolean, boolean, boolean)`. (Java
    /// takes the address set, and does not use it.)
    pub fn new(
        score_threshold: f32,
        multi_threshold: f32,
        always_apply_fid_labels: bool,
        create_bookmarks_enabled: bool,
        ignore_compiler_spec: bool,
    ) -> Self {
        Self {
            name_analysis: MatchNameAnalysis::new(),
            affected_locations: AddressSet::new(),
            multi_match_names: BTreeMap::new(),
            conflict_functions: Vec::new(),
            always_apply_fid_labels,
            score_threshold,
            multi_name_score_threshold: multi_threshold,
            create_bookmarks_enabled,
            ignore_compiler_spec,
            status_msg: None,
        }
    }

    /// `getStatusMsg`: why the command failed, if it did.
    pub fn get_status_msg(&self) -> Option<&str> {
        self.status_msg.as_deref()
    }

    /// `getFIDLocations`: the entry points that were given names.
    pub fn get_fid_locations(&self) -> &AddressSet {
        &self.affected_locations
    }

    /// `applyTo(Program, TaskMonitor)` with the standard [`FidService`].
    pub fn apply_to(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        self.apply_to_with_service(program, monitor, &FidService::standard())
    }

    /// `applyTo(Program, TaskMonitor)` using `service` (Java makes `new FidService()`): false when
    /// no database applies to the program, the search fails or is cancelled.
    pub fn apply_to_with_service(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor, service: &FidService) -> bool {
        let program_id = FidProgramID::from_program(program, self.ignore_compiler_spec);
        if !service.can_process(&program_id) {
            return false;
        }
        let mut fid_query_service = match service.open_fid_query_service(&program_id, false) {
            Ok(fid_query_service) => fid_query_service,
            Err(e) => {
                self.status_msg = Some(e.to_string());
                return false;
            }
        };
        let outcome = self.apply_with_query_service(program, monitor, service, &fid_query_service);
        fid_query_service.close();
        match outcome {
            Ok(applied) => applied,
            Err(ApplyError::Cancelled(_)) => false,
            Err(ApplyError::Failed(message)) => {
                self.status_msg = Some(message);
                false
            }
        }
    }

    pub(crate) fn apply_with_query_service(
        &mut self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        service: &FidService,
        fid_query_service: &crate::feature::fid::db::fid_query_service::FidQueryService,
    ) -> Result<bool, ApplyError> {
        monitor.set_message("FID Analysis");
        let process_program = match service.process_program(program, fid_query_service, self.score_threshold, monitor) {
            Ok(results) => results,
            Err(ProcessProgramError::Cancelled(e)) => return Err(ApplyError::Cancelled(e)),
            Err(e) => return Err(ApplyError::Failed(e.to_string())),
        };

        for entry in &process_program {
            monitor.check_cancelled()?;
            monitor.increment_progress(1);
            let (is_thunk, entry_point) = {
                let functions = program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                match functions.function(entry.function) {
                    Some(function) => (function.is_thunk(), function.entry().clone()),
                    None => continue,
                }
            };
            if is_thunk {
                continue;
            }

            if !entry.matches.is_empty() {
                self.process_matches(entry, program, monitor)?;
            } else {
                let name = program.function_name_at(&entry_point).unwrap_or_default();
                Msg::trace(&"ApplyFidEntriesCommand", &format!("no results for function {name} at {entry_point}"));
            }
        }
        self.apply_conflict_labels(program);
        Ok(true)
    }

    fn process_matches(
        &mut self,
        result: &FidSearchResult,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        if result.matches.is_empty() {
            // nothing to do - eliminate functions above might have removed all possibilities
            return Ok(());
        }

        self.name_analysis.analyze_names(&result.matches, program, monitor)?;
        if self.name_analysis.get_most_optimistic_count() > 1 {
            // If we can't narrow down to a single name
            if self.name_analysis.get_overall_score() < self.multi_name_score_threshold {
                return Ok(());
            }
        }
        self.name_analysis.analyze_libraries(&result.matches, MAGIC_MULTIPLE_LIBRARY_LIMIT, monitor)?;

        let mut bookmark_contents: String;
        let mut plate_comment_contents: String;
        let mut new_function_name: Option<String> = None;
        if self.name_analysis.num_names() == 1 {
            // If all names are the same, up to a difference in '_' prefix
            bookmark_contents = "Library Function - Single Match, ".to_string();
            plate_comment_contents = "Library Function - Single Match".to_string();
            new_function_name = self.name_analysis.names().next().map(str::to_string);
        } else {
            // If names are different in some way
            bookmark_contents = "Library Function - Multiple Matches, ".to_string();
            plate_comment_contents = "Library Function - Multiple Matches".to_string();
            if self.name_analysis.get_most_optimistic_count() == 1 {
                new_function_name = self.name_analysis.get_most_optimistic_name().map(str::to_string);
                plate_comment_contents.push_str(" With Same Base Name");
                bookmark_contents.push_str("Same ");
            } else {
                plate_comment_contents.push_str(" With Different Base Names");
                bookmark_contents.push_str("Different ");
            }
        }

        let plate_comment_contents = self.generate_comment(&plate_comment_contents, monitor)?;
        let bookmark_contents = self.generate_bookmark(&bookmark_contents);

        self.apply_markup(program, result.function, new_function_name, &plate_comment_contents, &bookmark_contents, monitor)
    }

    /// Constructs the list of names as they should appear in the comment for the function.
    fn list_names(&self, monitor: &dyn TaskMonitor) -> Result<String, CancelledException> {
        let mut buffer = String::new();
        let names: Vec<&str> = self.name_analysis.names().collect();
        let mut counter = 0;
        let mut consumed = 0;
        for name in &names {
            monitor.check_cancelled()?;
            consumed += 1;
            let mut display = (*name).to_string();
            if let Some(full) = self.name_analysis.get_versions(name).and_then(|v| v.demangled_full.as_ref()) {
                display = full.clone();
            }
            buffer.push(' ');
            buffer.push_str(&display);
            buffer.push('\n');
            counter += 1;
            if counter > 3 {
                break;
            }
        }
        if consumed < names.len() {
            buffer.push_str(&format!("  {} names - too many to list\n", self.name_analysis.num_names()));
        }
        Ok(buffer)
    }

    fn list_libraries(&self, monitor: &dyn TaskMonitor) -> Result<String, CancelledException> {
        let mut buffer = String::new();
        if self.name_analysis.num_libraries() == 1 {
            buffer.push_str("Library: ");
        } else {
            buffer.push_str("Libraries: ");
        }
        if self.name_analysis.num_libraries() < MAGIC_MULTIPLE_LIBRARY_LIMIT {
            for (counter, library) in self.name_analysis.libraries().enumerate() {
                monitor.check_cancelled()?;
                if counter != 0 {
                    buffer.push_str(", ");
                }
                buffer.push_str(library);
            }
        } else {
            buffer.push_str(&format!("{} - too many to list", self.name_analysis.num_libraries()));
        }
        Ok(buffer)
    }

    fn generate_comment(&self, header: &str, monitor: &dyn TaskMonitor) -> Result<String, CancelledException> {
        let mut buffer = String::new();
        buffer.push_str(header);
        // append names, class, and library info buffer
        buffer.push('\n');
        buffer.push_str(&self.list_names(monitor)?);
        buffer.push('\n');
        buffer.push_str(&self.list_libraries(monitor)?);
        Ok(buffer)
    }

    fn generate_bookmark(&self, bookmark: &str) -> String {
        let mut buffer = String::new();
        if self.create_bookmarks_enabled {
            buffer.push_str(bookmark);
            buffer.push(' ');
            buffer.push_str(self.name_analysis.names().next().unwrap_or_default());
        }
        buffer
    }

    fn apply_markup(
        &mut self,
        program: &ProgramDB,
        function: FunctionId,
        new_function_name: Option<String>,
        plate_comment_contents: &str,
        bookmark_contents: &str,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let Some(entry) = Self::entry_of(program, function) else { return Ok(()) };

        // don't need to apply fid unless there are no "good" symbols or the option is set to
        // always do it.
        if !self.always_apply_fid_labels && Self::has_user_or_imported_symbols(program, &entry) {
            return Ok(());
        }

        match new_function_name {
            // single name case ok
            Some(name) => self.add_function_label(program, &entry, &name),
            // multiple names
            None => self.add_function_label_multiple_matches(program, function, &entry, monitor)?,
        }
        if !plate_comment_contents.is_empty() {
            program.set_comment(&entry, CommentType::Plate, Some(plate_comment_contents));
        }
        if !bookmark_contents.is_empty() {
            program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                &entry,
                bookmark_type::ANALYSIS,
                FID_BOOKMARK_CATEGORY,
                bookmark_contents,
            );
        }
        Ok(())
    }

    fn entry_of(program: &ProgramDB, function: FunctionId) -> Option<Address> {
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        functions.function(function).map(|f| f.entry().clone())
    }

    /// Returns true if there are symbol names at the function entry point that were either
    /// created by a user or an importer (i.e. trusted).
    fn has_user_or_imported_symbols(program: &ProgramDB, entry: &Address) -> bool {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        symbols
            .get_symbols(entry)
            .unwrap_or_default()
            .iter()
            .any(|symbol| symbol.get_source().is_higher_or_equal_priority_than(&SourceType::Imported))
    }

    fn add_function_label(&mut self, program: &ProgramDB, entry: &Address, new_function_name: &str) {
        self.remove_conflict_symbols(program, new_function_name);

        // now add the unique symbol name to the matched function - could have done this before
        // deduping but would have to check for it and ignore it - easier to do later
        self.add_symbol_to_function(program, entry, new_function_name);
    }

    /// `Symbol.delete()`: a function symbol takes its function with it (leaving a label of its
    /// name), any other symbol just goes.
    fn delete_symbol(program: &ProgramDB, symbol: &Arc<dyn Symbol>) {
        if symbol.get_symbol_type() == SymbolType::Function {
            program.remove_function(&symbol.get_address());
        } else {
            let symbols = program.get_symbol_table();
            symbols.write().unwrap_or_else(|p| p.into_inner()).delete_symbol(symbol.get_id());
        }
    }

    /// Deletes a symbol of the given name at the given address, returning the number of symbols
    /// remaining at the address.
    fn delete_symbol_named(match_name: &str, addr: &Address, program: &ProgramDB) -> usize {
        let symbols = {
            let table = program.get_symbol_table();
            let table = table.read().unwrap_or_else(|p| p.into_inner());
            table.get_symbols(addr).unwrap_or_default()
        };
        let mut num_symbols = symbols.len();
        if num_symbols <= 1 {
            return num_symbols;
        }
        // find the matching symbol and delete it
        if let Some(symbol) = symbols.iter().find(|symbol| symbol.get_name() == match_name) {
            Self::delete_symbol(program, symbol);
            num_symbols -= 1;
        }
        num_symbols
    }

    /// This is called when a single library match is made. It checks to see if the label of the
    /// single match is contained in the set of "FID conflict" functions with multiple matches. If
    /// it is, that label is removed from the other function(s) since it is no longer a
    /// possibility. Also checks those locations to see if there is only one label left and if so,
    /// removes the "FID conflict" bookmark.
    fn remove_conflict_symbols(&self, program: &ProgramDB, match_name: &str) {
        let Some(list) = self.multi_match_names.get(match_name) else { return };
        for addr in list {
            let num_symbols = Self::delete_symbol_named(match_name, addr, program);
            if num_symbols <= 1 {
                // Only one symbol left, delete the "FID conflict" bookmark
                let bookmarks = program.get_bookmark_store();
                let mut bookmarks = bookmarks.write().unwrap_or_else(|p| p.into_inner());
                let id = bookmarks
                    .get_bookmark(addr, bookmark_type::ANALYSIS, FIDCONFLICT_BOOKMARK_CATEGORY)
                    .map(|bookmark| bookmark.id());
                if let Some(id) = id {
                    bookmarks.remove_bookmark(id);
                }
            }
        }
    }

    fn add_function_label_multiple_matches(
        &mut self,
        program: &ProgramDB,
        function: FunctionId,
        addr: &Address,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let preexisting_symbol = {
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            let symbols = program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            let symbol = functions
                .function(function)
                .and_then(|f| f.symbol_id())
                .and_then(|id| symbols.get_symbol(id).ok().flatten());
            symbol.is_some_and(|symbol| symbol.get_source() != SourceType::Default)
        };

        let unused_names = self.get_fid_names_that_dont_exist_somewhere_else(program);

        for function_name in &unused_names {
            monitor.check_cancelled()?;
            self.add_symbol_to_function(program, addr, function_name);
            self.multi_match_names.entry(function_name.clone()).or_default().push(addr.clone());
        }

        if unused_names.len() > 1 {
            if !preexisting_symbol {
                self.conflict_functions.push(addr.clone());
            }
            if self.create_bookmarks_enabled {
                program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                    addr,
                    bookmark_type::ANALYSIS,
                    FIDCONFLICT_BOOKMARK_CATEGORY,
                    "Multiple likely matching functions",
                );
            }
        }
        Ok(())
    }

    /// Applies the special FID_CONFLICT to the primary symbol on functions where we had multiple
    /// matches.
    fn apply_conflict_labels(&self, program: &ProgramDB) {
        for addr in &self.conflict_functions {
            let symbols = {
                let table = program.get_symbol_table();
                let table = table.read().unwrap_or_else(|p| p.into_inner());
                table.get_symbols(addr).unwrap_or_default()
            };
            if symbols.len() <= 1 {
                continue; // Only apply conflict label if more than one symbol at address
            }
            let Some(symbol) = symbols.iter().find(|symbol| symbol.is_primary()) else { continue };
            if symbol.get_parent_id() != GLOBAL_NAMESPACE_ID {
                continue;
            }
            let mut base_name = symbol.get_name().to_string();
            if base_name.starts_with(FID_CONFLICT) {
                continue; // Conflict label previously applied
            }
            if let Some(demangle) = NameVersions::demangle(program, &base_name) {
                base_name = crate::demangler::demangled::Demangled::get_name(&*demangle);
            }
            base_name = format!("{FID_CONFLICT}{base_name}");
            let created = {
                let table = program.get_symbol_table();
                let mut table = table.write().unwrap_or_else(|p| p.into_inner());
                let Ok(Some(global)) = table.get_namespace_by_id(GLOBAL_NAMESPACE_ID) else { continue };
                table.create_label_in_namespace(addr, &base_name, global, SourceType::Analysis)
            };
            match created {
                Ok(symbol) => {
                    let namespace = {
                        let table = program.get_symbol_table();
                        let table = table.read().unwrap_or_else(|p| p.into_inner());
                        table.get_namespace_by_id(symbol.get_parent_id()).ok().flatten()
                    };
                    let mut cmd = SetLabelPrimaryCmd::new(addr.clone(), symbol.get_name(), namespace);
                    cmd.apply(program);
                }
                Err(_) => Msg::warn(&"SymbolUtilities", &format!("Invalid symbol name: \"{base_name}\" at {addr}")),
            }
        }
    }

    /// Takes the set of FID matching names and returns the subset (in Java `HashSet` order) that
    /// includes only names that don't exist somewhere else in the program.
    fn get_fid_names_that_dont_exist_somewhere_else(&self, program: &ProgramDB) -> Vec<String> {
        let mut unused_names: Vec<String> = Vec::new();
        for name in self.name_analysis.names() {
            if !self.name_exists_somewhere_else(program, name) {
                if !unused_names.iter().any(|n| n == name) {
                    unused_names.push(name.to_string());
                }
                if unused_names.len() > MAGIC_MULTIPLE_MATCH_LIMIT {
                    break;
                }
            }
        }
        java_hash_set_order(unused_names)
    }

    fn contains_primary_symbol(program: &ProgramDB, name: &str) -> bool {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        symbols.get_global_symbols(name).unwrap_or_default().iter().any(|symbol| {
            matches!(symbol.get_symbol_type(), SymbolType::Function | SymbolType::Label) && symbol.is_primary()
        })
    }

    /// Checks to see if other functions exist with the same baseName or _baseName or __baseName.
    fn name_exists_somewhere_else(&self, program: &ProgramDB, base_name: &str) -> bool {
        if self.multi_match_names.contains_key(base_name) {
            // If this name is part of a multimatch, don't treat as a definitive label
            return false;
        }
        Self::contains_primary_symbol(program, base_name)
            || Self::contains_primary_symbol(program, &format!("_{base_name}"))
            || Self::contains_primary_symbol(program, &format!("__{base_name}"))
    }

    fn add_symbol_to_function(&mut self, program: &ProgramDB, address: &Address, name: &str) {
        let created = {
            let table = program.get_symbol_table();
            let mut table = table.write().unwrap_or_else(|p| p.into_inner());
            match table.get_namespace_by_id(GLOBAL_NAMESPACE_ID) {
                Ok(Some(global)) => table.create_label_in_namespace(address, name, global, SourceType::Analysis),
                _ => return,
            }
        };
        match created {
            Ok(_) => self.affected_locations.add_address(address),
            Err(_) => Msg::warn(&"SymbolUtilities", &format!("Invalid symbol name: \"{name}\" at {address}")),
        }
    }
}

/// Why [`ApplyFidEntriesCommand`]'s search stopped.
enum ApplyError {
    Cancelled(CancelledException),
    Failed(String),
}

impl From<CancelledException> for ApplyError {
    fn from(e: CancelledException) -> Self {
        ApplyError::Cancelled(e)
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::AddressSetView;
    use crate::feature::fid::db::fid_file_manager::FidFileManager;
    use crate::feature::fid::hash::test_support::toy_address;
    use crate::feature::fid::service::test_support::Fixture;
    use crate::util::task::DummyMonitor;

    fn service() -> FidService {
        FidService::new(Arc::new(FidFileManager::for_distribution(None)), Vec::new())
    }

    fn run(f: &Fixture, cmd: &mut ApplyFidEntriesCommand) -> bool {
        cmd.apply_with_query_service(&f.program, &DummyMonitor, &service(), &f.query_service).ok().unwrap_or(false)
    }

    fn command(threshold: f32, multi: f32, always: bool) -> ApplyFidEntriesCommand {
        ApplyFidEntriesCommand::new(threshold, multi, always, true, false)
    }

    fn symbol_names(program: &ProgramDB, offset: i64) -> Vec<String> {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let mut names: Vec<String> = symbols
            .get_symbols(&toy_address(program, offset))
            .unwrap()
            .iter()
            .map(|s| s.get_name().to_string())
            .collect();
        names.sort();
        names
    }

    fn bookmark(program: &ProgramDB, offset: i64, category: &str) -> Option<String> {
        let bookmarks = program.get_bookmark_store();
        let bookmarks = bookmarks.read().unwrap();
        bookmarks
            .get_bookmark(&toy_address(program, offset), bookmark_type::ANALYSIS, category)
            .map(|b| b.comment().to_string())
    }

    fn plate(program: &ProgramDB, offset: i64) -> Option<String> {
        program.get_comment(CommentType::Plate, &toy_address(program, offset))
    }

    /// Adds a label of `source` at `offset`.
    fn add_label(program: &ProgramDB, offset: i64, source: SourceType) {
        let symbols = program.get_symbol_table();
        symbols.write().unwrap().create_label(&toy_address(program, offset), "mine", source).unwrap();
    }

    fn strings(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_names_java_hashset_yields_are_ordered_by_bucket() {
        // "foo" hashes to bucket 7 and "bar" to bucket 2 of the default 16
        assert_eq!(java_hash_set_order(strings(&["foo", "bar"])), strings(&["bar", "foo"]));
        assert_eq!(java_hash_set_order(strings(&["bar", "foo"])), strings(&["bar", "foo"]));
        assert!(java_hash_set_order(Vec::new()).is_empty());
        // the names of one bucket stay in the order added ("Aa" and "BB" collide)
        assert_eq!(java_hash_set_order(strings(&["BB", "Aa"])), strings(&["BB", "Aa"]));
    }

    #[test]
    fn a_single_match_labels_the_function_and_marks_it() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        let mut cmd = command(3.0, 30.0, false);
        assert!(run(&f, &mut cmd));

        assert_eq!(symbol_names(&f.program, 0x1000), strings(&["f", "foo"]), "the label is added");
        assert_eq!(
            plate(&f.program, 0x1000).as_deref(),
            Some("Library Function - Single Match\n foo\n\nLibrary: lib 1 x")
        );
        assert_eq!(
            bookmark(&f.program, 0x1000, FID_BOOKMARK_CATEGORY).as_deref(),
            Some("Library Function - Single Match,  foo")
        );
        assert!(cmd.get_fid_locations().contains(&toy_address(&f.program, 0x1000)));
        assert!(!cmd.get_fid_locations().contains(&toy_address(&f.program, 0x100a)));
        assert!(bookmark(&f.program, 0x1000, FIDCONFLICT_BOOKMARK_CATEGORY).is_none());
    }

    #[test]
    fn no_bookmark_is_made_when_bookmarks_are_off() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        let mut cmd = ApplyFidEntriesCommand::new(3.0, 30.0, false, false, false);
        assert!(run(&f, &mut cmd));
        assert!(bookmark(&f.program, 0x1000, FID_BOOKMARK_CATEGORY).is_none());
        assert!(plate(&f.program, 0x1000).is_some());
    }

    #[test]
    fn a_function_below_the_score_threshold_is_left_alone() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        let mut cmd = command(14.6, 30.0, false);
        assert!(run(&f, &mut cmd));
        assert_eq!(symbol_names(&f.program, 0x1000), strings(&["f"]));
        assert!(plate(&f.program, 0x1000).is_none());
        assert!(cmd.get_fid_locations().is_empty());
    }

    #[test]
    fn names_a_user_gave_are_kept_unless_always_apply_is_set() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        add_label(&f.program, 0x1000, SourceType::UserDefined);
        let mut cmd = command(3.0, 30.0, false);
        assert!(run(&f, &mut cmd));
        assert_eq!(symbol_names(&f.program, 0x1000), strings(&["f", "mine"]));
        assert!(plate(&f.program, 0x1000).is_none());

        let mut cmd = command(3.0, 30.0, true);
        assert!(run(&f, &mut cmd));
        assert_eq!(symbol_names(&f.program, 0x1000), strings(&["f", "foo", "mine"]));
    }

    #[test]
    fn imported_names_are_kept_too() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        add_label(&f.program, 0x1000, SourceType::Imported);
        assert!(run(&f, &mut command(3.0, 30.0, false)));
        assert_eq!(symbol_names(&f.program, 0x1000), strings(&["f", "mine"]));
    }

    #[test]
    fn several_names_label_the_function_with_all_of_them_and_mark_the_conflict() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        let other = f.another_library("other");
        f.add_in(&other, "bar", &f.a_plain);
        let mut cmd = command(3.0, 0.0, false);
        assert!(run(&f, &mut cmd));

        assert_eq!(symbol_names(&f.program, 0x1000), strings(&["bar", "f", "foo"]));
        let plate = plate(&f.program, 0x1000).unwrap();
        assert!(plate.starts_with("Library Function - Multiple Matches With Different Base Names\n"), "{plate}");
        assert!(plate.contains(" bar\n") && plate.contains(" foo\n"), "{plate}");
        assert!(plate.ends_with("Libraries: lib 1 x, other 1 x") || plate.ends_with("Libraries: other 1 x, lib 1 x"), "{plate}");
        assert_eq!(
            bookmark(&f.program, 0x1000, FID_BOOKMARK_CATEGORY).as_deref(),
            Some("Library Function - Multiple Matches, Different  bar")
        );
        assert_eq!(
            bookmark(&f.program, 0x1000, FIDCONFLICT_BOOKMARK_CATEGORY).as_deref(),
            Some("Multiple likely matching functions")
        );
    }

    #[test]
    fn several_names_below_the_multiple_match_threshold_label_nothing() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        let other = f.another_library("other");
        f.add_in(&other, "bar", &f.a_plain);
        let mut cmd = command(3.0, 30.0, false);
        assert!(run(&f, &mut cmd));
        assert_eq!(symbol_names(&f.program, 0x1000), strings(&["f"]));
        assert!(cmd.get_fid_locations().is_empty());
    }

    #[test]
    fn names_that_differ_only_by_underscores_are_one_name() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        let other = f.another_library("other");
        f.add_in(&other, "_foo", &f.a_plain);
        let mut cmd = command(3.0, 30.0, false);
        assert!(run(&f, &mut cmd));
        let plate = plate(&f.program, 0x1000).unwrap();
        assert!(plate.starts_with("Library Function - Single Match
"), "{plate}");
        assert!(plate.ends_with("Libraries: lib 1 x, other 1 x") || plate.ends_with("Libraries: other 1 x, lib 1 x"), "{plate}");
        assert!(bookmark(&f.program, 0x1000, FIDCONFLICT_BOOKMARK_CATEGORY).is_none());
    }

    #[test]
    fn the_command_reports_no_status_on_success() {
        let f = Fixture::new();
        let mut cmd = command(3.0, 30.0, false);
        assert!(run(&f, &mut cmd));
        assert!(cmd.get_status_msg().is_none());
    }
}
